#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests of secureboot.py (PE tests require scripts/requirements.txt).

  python3 scripts/lib/test_secureboot.py

The PCR models are checked against the event logs and quoted PCRs of the
real gcp-snp and gcp-tdx runs in tests/fixtures/reports/: replaying the
measurements the model computes must give the PCRs the vTPM quoted, for the
runs with a certificate db (2026-10-09) and with the committed keyless
Secure Boot files (2026-10-10). The root hash reader (the release ID on the
UKI's command line) is checked with crafted command lines and PE files.

The gcp-tdx RTMR models are checked the same way against the TD quotes of
those reports, with the committed reference files platforms/gcp-tdx/
firmware.json and rtmr0-hosts.json for what the reports do not hold; the
UKI-side hashing (SHA-384 Authenticode, systemd-stub's section events), the
TDX firmware parser and the CCEL parser with crafted files. With
VOS_TDVF_FD set to Google's TDVF binaries (paths separated by ':'), their
MRTD and CFV are checked against firmware.json too.
"""

import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import secureboot as sb  # noqa: E402

REPO = os.path.normpath(os.path.join(HERE, "..", ".."))
REPORTS = os.path.join(REPO, "tests", "fixtures", "reports")
# dbx.bin is uefi.org's dbxupdate_x64_1.bin; DBX_SHA256 is its signature
# lists, the dbx GCE enrolls by default.
DBX_FILE_SHA256 = "1d0ef6d139ba323a2b293ff825701cd37fa840cb636d11760d6096e2b4ddea81"
DBX_SHA256 = "14bbeada46dcb45efb204f3dce6b80b346b87294c04690a1dd121c4136afaca9"


def report_doc(name):
    """The JSON document of a committed report."""
    with open(os.path.join(REPORTS, name), encoding="utf-8") as f:
        lines = f.read().split("\n")
    b = lines.index("<!-- vopenshell-report-json:begin -->")
    e = lines.index("<!-- vopenshell-report-json:end -->")
    return json.loads("\n".join(lines[b + 2:e - 1]))


def report_evidence(name):
    """The primary appraisal's evidence in a committed report."""
    return [a for a in report_doc(name)["appraisals"] if a.get("role") == "primary"][0]["evidence"]


def variable(data):
    name_len, data_len = struct.unpack_from("<QQ", data, 16)
    return data[32:32 + 2 * name_len].decode("utf-16-le"), data[32 + 2 * name_len:32 + 2 * name_len + data_len]


def minimal_pe(sections, trailing=b"", cert=b""):
    """A PE32+ file with the given section contents (file-aligned to 0x200)."""
    n = len(sections)
    pe_off = 0x80
    opt_size = 112 + 16 * 8
    headers_end = pe_off + 4 + 20 + opt_size + 40 * n
    size_of_headers = (headers_end + 0x1FF) & ~0x1FF
    raw = []
    ptr = size_of_headers
    for body in sections:
        body = body + b"\0" * (-len(body) % 0x200)
        raw.append((ptr, body))
        ptr += len(body)
    data = bytearray(size_of_headers)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe_off)
    data[pe_off:pe_off + 4] = b"PE\0\0"
    coff = pe_off + 4
    struct.pack_into("<HHIIIHH", data, coff, 0x8664, n, 0, 0, 0, opt_size, 0x22)
    opt = coff + 20
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 60, size_of_headers)
    struct.pack_into("<I", data, opt + 64, 0x12345678)  # CheckSum, not hashed
    struct.pack_into("<I", data, opt + 108, 16)  # NumberOfRvaAndSizes
    sec = opt + opt_size
    for i, (p, body) in enumerate(raw):
        s = sec + 40 * i
        data[s:s + 8] = b".s%d" % i + b"\0" * (8 - len(b".s%d" % i))
        struct.pack_into("<II", data, s + 16, len(body), p)
    for p, body in raw:
        data += body
    data += trailing
    if cert:
        struct.pack_into("<II", data, opt + 112 + 4 * 8, len(data), len(cert))
        data += cert
    return bytes(data), size_of_headers, opt


class Authenticode(unittest.TestCase):
    def test_hash_skips_checksum_and_certificate_table(self):
        pe, size_of_headers, opt = minimal_pe([b"code" * 100, b"data" * 50])
        cert_dir = opt + 112 + 4 * 8
        want = hashlib.sha256(pe[:opt + 64] + pe[opt + 68:cert_dir] + pe[cert_dir + 8:]).digest()
        self.assertEqual(sb.authenticode_sha256(pe), want)
        other = bytearray(pe)
        struct.pack_into("<I", other, opt + 64, 0)
        self.assertEqual(sb.authenticode_sha256(bytes(other)), want)
        other[size_of_headers] ^= 1
        self.assertNotEqual(sb.authenticode_sha256(bytes(other)), want)

    def test_signature_does_not_change_the_hash_but_is_refused(self):
        pe, _, _ = minimal_pe([b"code" * 100])
        signed, _, _ = minimal_pe([b"code" * 100], cert=b"\x08\0\0\0\0\x02\x02\0" + b"x" * 24)
        self.assertEqual(sb.authenticode_sha256(signed, unsigned=False), sb.authenticode_sha256(pe))
        with self.assertRaises(sb.Error):
            sb.authenticode_sha256(signed)

    def test_trailing_data_is_refused(self):
        pe, _, _ = minimal_pe([b"code" * 100], trailing=b"tail")
        with self.assertRaises(sb.Error):
            sb.authenticode_sha256(pe)
        with self.assertRaises(sb.Error):
            sb.authenticode_sha256(b"MZ" + b"\0" * 100)

    def test_sha384_hashes_the_same_bytes(self):
        # The firmware's RTMR1 event: the same Authenticode bytes, SHA-384.
        pe, size_of_headers, opt = minimal_pe([b"code" * 100, b"data" * 50])
        cert_dir = opt + 112 + 4 * 8
        want = hashlib.sha384(pe[:opt + 64] + pe[opt + 68:cert_dir] + pe[cert_dir + 8:]).digest()
        self.assertEqual(sb.authenticode_sha384(pe), want)
        self.assertEqual(sb.authenticode(pe, "sha384"), want)
        self.assertEqual(sb.authenticode(pe, "sha256"), sb.authenticode_sha256(pe))
        other = bytearray(pe)
        struct.pack_into("<I", other, opt + 64, 0)
        self.assertEqual(sb.authenticode_sha384(bytes(other)), want)
        other[size_of_headers + 1] ^= 1
        self.assertNotEqual(sb.authenticode_sha384(bytes(other)), want)

    def test_sha384_keeps_the_refusals(self):
        signed, _, _ = minimal_pe([b"code" * 100], cert=b"\x08\0\0\0\0\x02\x02\0" + b"x" * 24)
        trailing, _, _ = minimal_pe([b"code" * 100], trailing=b"tail")
        for pe, reason in ((signed, "is signed"), (trailing, "4 bytes outside its headers and sections")):
            with self.assertRaises(sb.Error) as cm:
                sb.authenticode_sha384(pe)
            self.assertIn(reason, str(cm.exception))
        self.assertEqual(sb.authenticode_sha384(signed, unsigned=False),
                         sb.authenticode_sha384(minimal_pe([b"code" * 100])[0]))
        with self.assertRaises(sb.Error) as cm:
            sb.authenticode(signed, "sha1")
        self.assertIn("no Authenticode hash 'sha1'", str(cm.exception))

    def test_nonstandard_hash_layouts_and_overlapping_sections_are_refused(self):
        pe, _, opt = minimal_pe([b"code", b"data"])
        for directories in (0, 4, 5, 17):
            altered = bytearray(pe)
            struct.pack_into("<I", altered, opt + 108, directories)
            with self.assertRaisesRegex(sb.Error, "exactly 16"):
                sb.authenticode_sha256(altered)
        altered = bytearray(pe)
        table = opt + 240
        first = struct.unpack_from("<I", altered, table + 20)[0]
        struct.pack_into("<I", altered, table + 40 + 20, first)
        with self.assertRaisesRegex(sb.Error, "overlapping"):
            sb.authenticode_sha256(altered)


def uki(cmdline, names=(b".cmdline",), virtual_size=None):
    """A PE file with a code section, then one section holding `cmdline` per
    name in `names`, with VirtualSize len(cmdline) (as ukify writes it)
    unless `virtual_size` is given."""
    data, _, opt = minimal_pe([b"code" * 100] + [cmdline] * len(names))
    data = bytearray(data)
    for i, name in enumerate(names):
        s = opt + 112 + 16 * 8 + 40 * (i + 1)
        data[s:s + 8] = name.ljust(8, b"\0")
        struct.pack_into("<I", data, s + 8, len(cmdline) if virtual_size is None else virtual_size)
    return bytes(data)


def resize_optional_header(data, delta):
    """`data` (from uki or minimal_pe) with an optional header `delta` bytes
    longer (zero data directories added) or shorter (its last, zero, data
    directories removed): the section table moves, the sections do not."""
    coff = 0x84
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    end = coff + 20 + opt_size
    size_of_headers = struct.unpack_from("<I", data, end - opt_size + 60)[0]
    if delta > 0:
        assert data[size_of_headers - delta:size_of_headers] == bytes(delta)
        out = data[:end] + bytes(delta) + data[end:size_of_headers - delta] + data[size_of_headers:]
    else:
        assert data[end + delta:end] == bytes(-delta)
        out = data[:end + delta] + data[end:size_of_headers] + bytes(-delta) + data[size_of_headers:]
    out = bytearray(out)
    struct.pack_into("<H", out, coff + 16, opt_size + delta)
    struct.pack_into("<I", out, coff + 20 + 108, (opt_size + delta - 112) // 8)  # NumberOfRvaAndSizes
    return bytes(out)


class UkiRoothash(unittest.TestCase):
    """The release ID from the UKI's .cmdline section, read as attestd's
    release_id_from_cmdline reads the booted kernel's command line, but
    stricter."""

    H = hashlib.sha256(b"root").hexdigest()
    G = hashlib.sha256(b"another root").hexdigest()

    def refused(self, data, reason):
        with self.assertRaises(sb.Error) as cm:
            sb.uki_roothash(data)
        self.assertIn(reason, str(cm.exception))

    def test_reads_the_root_hash(self):
        h = self.H.encode()
        # The shape of mkosi's command line: roothash= first, one trailing NUL.
        self.assertEqual(sb.uki_roothash(uki(b"roothash=%s panic=10 systemd.volatile=state console=ttyS0\0" % h)),
                         self.H)
        # attestd accepts a repeated identical value, and so does this.
        self.assertEqual(sb.uki_roothash(uki(b"ro  roothash=%s quiet roothash=%s\0\0" % (h, h))), self.H)
        # The longest command line read.
        cmdline = b"roothash=%s " % h
        self.assertEqual(sb.uki_roothash(uki(cmdline + b"a" * (sb.MAX_CMDLINE - len(cmdline)))), self.H)

    def test_section_table_follows_the_optional_header(self):
        # The section table starts SizeOfOptionalHeader bytes after the COFF
        # header, whatever that size is (240 in the build's UKIs).
        cmdline = b"roothash=%s panic=10\0" % self.H.encode()
        for delta in (16, -16):
            with self.subTest(delta=delta):
                data = resize_optional_header(uki(cmdline), delta)
                self.assertEqual(struct.unpack_from("<H", data, 0x84 + 16)[0], 240 + delta)
                self.assertEqual(sb.uki_roothash(data), self.H)

    def test_section_size_is_the_one_objcopy_copies(self):
        # min(VirtualSize, SizeOfRawData): what follows VirtualSize in the
        # file is not part of the section.
        self.assertEqual(sb.pe_section(uki(b"abc\x01", virtual_size=3), ".cmdline", 4096), b"abc")
        self.assertEqual(sb.uki_roothash(uki(b"roothash=%s\x01\x02" % self.H.encode(), virtual_size=73)), self.H)
        # SizeOfRawData (here 512) if VirtualSize is 0 or larger.
        for virtual_size in (0, 513):
            self.assertEqual(sb.pe_section(uki(b"abc", virtual_size=virtual_size), ".cmdline", 4096),
                             b"abc" + bytes(509))

    def test_refuses_command_lines_without_one_release_id(self):
        h, g = self.H.encode(), self.G.encode()
        for cmdline, reason in (
            (b"panic=10\0", "no roothash= on the UKI command line 'panic=10'"),
            (b"", "no roothash="),
            (b"x.roothash=%s" % h, "no roothash="),
            (b"usrhash=%s" % h, "no roothash="),
            (b"roothash=%s roothash=%s" % (h, g), "conflicting roothash= values"),
            (b"roothash=" + self.H.upper().encode(), "is not 64 lowercase hex digits"),
            (b"roothash=" + h[:63], "is not 64 lowercase hex digits"),
            (b"roothash=" + h + b"0", "is not 64 lowercase hex digits"),
            (b"roothash=", "is not 64 lowercase hex digits"),
            (b"roothash=%s roothash=" % h, "is not 64 lowercase hex digits"),
            (b"roothash=%s\tquiet" % h, "the byte 0x09 at offset 73, not printable ASCII"),
            (b"quiet\nroothash=%s" % h, "the byte 0x0a at offset 5"),
            # attestd does not split at \x0b; Python's str.split() would.
            (b"quiet\x0broothash=%s roothash=%s" % (g, h), "the byte 0x0b at offset 5"),
            (b"roothash=%s\0roothash=%s" % (h, g), "the byte 0x00 at offset 73"),
            (b"roothash=%s caf\xc3\xa9" % h, "the byte 0xc3"),
            (b"roothash=%s \x1b[8m" % h, "the byte 0x1b"),
            # systemd sees one token foo="x roothash=... y", so no roothash=.
            (b'foo="x roothash=%s y"' % h, "a quote (0x22) at offset 4: systemd does not split"),
            (b"foo='x roothash=%s y'" % h, "a quote (0x27) at offset 4"),
            (b'roothash=%s "quiet"' % h, "a quote (0x22) at offset 74"),
            (b"roothash=%s " % h + b"a" * sb.MAX_CMDLINE, "has %d bytes, more than 4096" % (sb.MAX_CMDLINE + 74)),
        ):
            with self.subTest(cmdline=cmdline[:80]):
                self.refused(uki(cmdline), reason)

    def test_refuses_a_malformed_uki(self):
        cmdline = b"roothash=%s\0" % self.H.encode()
        good = uki(cmdline)
        self.assertEqual(sb.uki_roothash(good), self.H)
        self.refused(b"\x7fELF" + good[4:], "no MZ header")
        self.refused(b"MZ" + bytes(10), "no MZ header")
        bad = bytearray(good)
        bad[0x80:0x84] = b"PE\0\1"
        self.refused(bytes(bad), "no PE signature")
        bad = bytearray(good)
        struct.pack_into("<I", bad, 0x3C, len(good) - 10)
        self.refused(bytes(bad), "no PE signature")
        bad = bytearray(good)
        struct.pack_into("<H", bad, 0x84 + 2, 0xFFFF)  # NumberOfSections
        self.refused(bytes(bad), "section table out of range")
        self.refused(uki(cmdline, names=(b".osrel",)), "0 .cmdline sections, expected 1")
        self.refused(uki(cmdline, names=(b".cmdlin",)), "0 .cmdline sections, expected 1")
        self.refused(uki(cmdline, names=(b".cmdline", b".cmdline")), "2 .cmdline sections, expected 1")
        bad = bytearray(good)
        s = 0x84 + 20 + 112 + 16 * 8 + 40
        struct.pack_into("<I", bad, s + 20, len(good) - 10)  # PointerToRawData
        self.refused(bytes(bad), "the .cmdline section ends past the end of the file")
        # Every truncation before the end of the section raises Error, and
        # nothing else.
        end = struct.unpack_from("<I", good, s + 20)[0] + len(cmdline)
        for n in range(end):
            with self.assertRaises(sb.Error):
                sb.uki_roothash(good[:n])

    def test_roothash_file_must_agree(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "uki.efi")
            with open(path, "wb") as f:
                f.write(uki(b"roothash=%s panic=10\0" % self.H.encode()))
            self.assertEqual(sb.roothash(path), self.H)
            for content, ok in ((self.H + "\n", True), (" %s \n" % self.H, True), (self.G + "\n", False),
                                (self.H[:63] + "\n", False), ("", False)):
                with open(os.path.join(d, "image.roothash"), "w", encoding="ascii") as f:
                    f.write(content)
                if ok:
                    self.assertEqual(sb.roothash(path, f.name), self.H)
                else:
                    with self.assertRaises(sb.Error) as cm:
                        sb.roothash(path, f.name)
                    self.assertIn("does not hold the root hash on the UKI's command line (%s)" % self.H,
                                  str(cm.exception))

    def test_command(self):
        """`secureboot.py roothash` prints the hash alone, or fails with the
        reason on stderr (scripts/build-image.sh relies on both)."""
        with tempfile.TemporaryDirectory() as d:
            good, bad = os.path.join(d, "good.efi"), os.path.join(d, "bad.efi")
            with open(good, "wb") as f:
                f.write(uki(b"roothash=%s panic=10\0" % self.H.encode()))
            with open(bad, "wb") as f:
                f.write(uki(b"roothash=%s roothash=%s\0" % (self.H.encode(), self.G.encode())))
            cmd = [sys.executable, "-I", os.path.join(HERE, "secureboot.py"), "roothash"]
            run = subprocess.run(cmd + [good], capture_output=True, text=True)
            self.assertEqual((run.returncode, run.stdout, run.stderr), (0, self.H + "\n", ""))
            run = subprocess.run(cmd + [bad], capture_output=True, text=True)
            self.assertEqual((run.returncode, run.stdout), (1, ""))
            self.assertTrue(run.stderr.startswith("secureboot.py: conflicting roothash= values"), run.stderr)
            run = subprocess.run(cmd + [os.path.join(d, "missing.efi")], capture_output=True, text=True)
            self.assertEqual((run.returncode, run.stdout), (1, ""))
            self.assertIn("secureboot.py: [Errno 2]", run.stderr)


class SignatureLists(unittest.TestCase):
    def test_db_layout(self):
        digest = bytes(range(32))
        esl = sb.esl_sha256(digest)
        self.assertEqual(len(esl), 76)
        self.assertEqual(esl[:16], uuid.UUID("c1c41626-504c-4092-aca9-41f936934328").bytes_le)
        self.assertEqual(struct.unpack_from("<III", esl, 16), (76, 0, 48))
        self.assertEqual(sb.check_esl(esl), [(sb.EFI_CERT_SHA256, sb.VOPENSHELL_OWNER, digest)])

    def test_variable_lists(self):
        lists = sb.esl_sha256(b"\x11" * 32) + sb.esl_x509(b"\x30\x03\x02\x01\x01")
        pkcs7 = b"p" * 40
        header = bytes(16) + struct.pack("<IHH", 24 + len(pkcs7), 0x0200, 0x0EF1) + \
            sb.EFI_CERT_TYPE_PKCS7.bytes_le + pkcs7
        self.assertEqual(sb.variable_lists(header + lists), lists)
        with self.assertRaises(sb.Error):
            sb.variable_lists(lists)

    def test_db_file(self):
        kek = sb.certificates()["KEK.der"]
        esl = sb.esl_sha256(bytes(range(32)))
        db = sb.auth_variable(esl, kek)
        self.assertEqual(sb.auth_variable(esl, kek), db)  # deterministic
        self.assertEqual(sb.variable_lists(db), esl)
        self.assertEqual(struct.unpack_from("<H", db, 0)[0], sb.AUTH_TIME[0])
        length, revision, cert_type = struct.unpack_from("<IHH", db, 16)
        self.assertEqual((revision, cert_type), (0x0200, 0x0EF1))
        self.assertIn(kek, db[40:16 + length])  # the SignedData names the KEK
        self.assertEqual(db[40], 0x30)

    def test_committed_dbx(self):
        dbx = sb._read(os.path.join(sb.SECUREBOOT_DIR, "dbx.bin"))
        self.assertEqual(hashlib.sha256(dbx).hexdigest(), DBX_FILE_SHA256)
        lists = sb.variable_lists(dbx)
        self.assertEqual(hashlib.sha256(lists).hexdigest(), DBX_SHA256)
        self.assertEqual(len(sb.check_esl(lists)), 186)


class Certificates(unittest.TestCase):
    def test_committed_certificates_are_derived(self):
        for name, der in sb.certificates().items():
            self.assertEqual(sb._read(os.path.join(sb.SECUREBOOT_DIR, name)), der, name)

    def test_points_are_on_the_curve(self):
        for _, label, _, _ in sb.CERTS:
            x, y = sb.nums_point(label)
            self.assertEqual(y * y % sb.P256_P, (x ** 3 - 3 * x + sb.P256_B) % sb.P256_P)
            self.assertEqual(y % 2, 0)
            self.assertIn(b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big"),
                          sb.certificates()[{b"vopenshell secure boot PK": "PK.der"}.get(label, "KEK.der")])

    def test_certificates_parse(self):
        try:
            from cryptography import x509
        except ImportError:
            self.skipTest("the cryptography package is not installed")
        for name, der in sb.certificates().items():
            cert = x509.load_der_x509_certificate(der)
            self.assertIn("no private key", cert.subject.rfc4514_string())
            self.assertEqual(cert.public_key().key_size, 256)


class PcrModel(unittest.TestCase):
    """The models of PCRs 7, 4 (gcp-snp) and 2 (gcp-tdx), with the inputs
    taken from real event logs (certificate db of the runs before the keyless
    change), must give the quoted PCRs."""

    def check(self, report, platform):
        ev = report_evidence(report)
        events = sb.parse_event_log(base64.b64decode(ev["tpm"]["event_log_b64"]))
        quoted = ev["tpm"]["pcrs"]
        var = {}
        authority = gpt = app = None
        for pcr, etype, digest, data in events:
            if etype == 0x80000001 and pcr == 7:
                name, value = variable(data)
                var[name] = value
            elif etype == 0x800000E0:
                authority = variable(data)[1]
            elif etype == 0x80000006:
                gpt = data
                self.assertEqual(hashlib.sha256(data).digest(), digest)
            elif etype == 0x80000003:
                app = digest
        self.assertEqual(var["SecureBoot"], b"\x01")
        self.assertEqual(hashlib.sha256(var["dbx"]).hexdigest(), DBX_SHA256)
        (pk_type, pk_owner, pk), = sb.check_esl(var["PK"])
        (_, _, kek), = sb.check_esl(var["KEK"])
        self.assertEqual((pk_type, pk_owner), (sb.EFI_CERT_X509, sb.GCE_X509_OWNER))
        self.assertEqual(var["PK"], sb.esl_x509(pk))
        self.assertEqual(sb.pcr7(pk, kek, var["db"], var["dbx"], authority).hex(), quoted["7"])
        if platform == "gcp-snp":
            self.assertEqual(sb.pcr4_snp(app).hex(), quoted["4"])
        else:
            self.assertEqual(sb.pcr2_tdx(gpt, app).hex(), quoted["2"])

    def test_gcp_snp(self):
        self.check("gcp-snp-20261009-analyst-verify.md", "gcp-snp")

    def test_gcp_tdx(self):
        self.check("gcp-tdx-20261009-analyst-verify.md", "gcp-tdx")


class KeylessBoots(unittest.TestCase):
    """The keyless runs of 2026-10-10: with the committed PK, KEK and dbx and
    a db holding the UKI's Authenticode hash, the model gives the quoted PCR
    7, and PCR 4 (gcp-snp) or PCR 2 (gcp-tdx); the manifest's Secure Boot
    artifacts are the committed files and the booted UKI."""

    def check(self, report, platform):
        doc = report_doc(report)
        ev = [a for a in doc["appraisals"] if a.get("role") == "primary"][0]["evidence"]
        events = sb.parse_event_log(base64.b64decode(ev["tpm"]["event_log_b64"]))
        app = [d for _, t, d, _ in events if t == 0x80000003]
        gpt = [data for _, t, _, data in events if t == 0x80000006]
        self.assertEqual(len(app), 1)
        app = app[0]
        read = lambda n: sb._read(os.path.join(sb.SECUREBOOT_DIR, n))  # noqa: E731
        pk, kek, dbx = read("PK.der"), read("KEK.der"), sb.variable_lists(read("dbx.bin"))
        db = sb.esl_sha256(app)
        quoted = ev["tpm"]["pcrs"]
        self.assertEqual(sb.pcr7(pk, kek, db, dbx, sb.VOPENSHELL_OWNER.bytes_le + app).hex(), quoted["7"])
        if platform == "gcp-snp":
            self.assertEqual(sb.pcr4_snp(app).hex(), quoted["4"])
        else:
            self.assertEqual(sb.pcr2_tdx(gpt[0], app).hex(), quoted["2"])
        self.assertEqual((quoted["12"], quoted["13"]), ("0" * 64, "0" * 64))
        artifacts = doc["manifest"]["artifacts"]
        self.assertEqual(artifacts["uki-authenticode"], app.hex())
        for name, data in (("db", db), ("pk", pk), ("kek", kek), ("dbx", dbx)):
            self.assertEqual(artifacts["secure-boot-" + name], hashlib.sha256(data).hexdigest(), name)

    def test_gcp_snp(self):
        self.check("gcp-snp-20261010-keyless-analyst-verify.md", "gcp-snp")

    def test_gcp_tdx(self):
        self.check("gcp-tdx-20261010-keyless-analyst-verify.md", "gcp-tdx")


# --- gcp-tdx: RTMRs, the TDX firmware and the CCEL ----------------------------------------------

TDX_DIR = os.path.join(REPO, "platforms", "gcp-tdx")
H384 = re.compile("[0-9a-f]{96}")
STUB_257 = b"#### LoaderInfo: systemd-stub 257.13-1~deb13u1 ####"
# The sections of the build's UKIs, in systemd-stub's order.
UKI_SECTIONS = [".linux", ".osrel", ".cmdline", ".initrd", ".uname", ".sbat"]
# RTMR0 of the two boots with the second ACPI triple, VM al of
# tests/gcp/run.sh run 20261009-175727 and VM pv of run 20261010-085341, as
# the pre-deploy verify of each printed it in its run's transcript (the
# evidence of those boots is not committed), with the report of the same
# release.
ACPI_1_BOOTS = (
    ("20261009-175727 al", "gcp-tdx-20261009-analyst-verify.md",
     "fe4310a6e79862614bcc3b5f26a886441d4da3db28bfe9f8a0fc8a957d3785118efd1f5df7312f19a00fea59abb21a18"),
    ("20261010-085341 pv", "gcp-tdx-20261010-keyless-analyst-verify.md",
     "2f2980e9f5c0ac2544f0c348170285ce50f69b8ba899edcce5a932460a87eb0c9bc6de6d53b5052b7351b199cda46149"),
)


def tdx_reports():
    return sorted(n for n in os.listdir(REPORTS) if n.startswith("gcp-tdx-"))


def load_json(name):
    with open(os.path.join(TDX_DIR, name), encoding="utf-8") as f:
        return json.load(f)


def reports_firmware():
    """The firmware the committed gcp-tdx reports booted: Google's TDVF
    pinned on 2026-10-14, kept for these tests after GCE moved to newer
    firmware and platforms/gcp-tdx/firmware.json followed."""
    path = os.path.join(TDX_DIR, "..", "..", "crates", "verifier", "tests", "data",
                        "gcp-tdx-firmware-20261014.json")
    with open(path, encoding="utf-8") as f:
        entry, = json.load(f)
    return entry


def digest48(test, value):
    test.assertTrue(isinstance(value, str) and H384.fullmatch(value), value)
    test.assertNotEqual(value, "0" * 96)
    return bytes.fromhex(value)


def host_inputs(host):
    """An rtmr0-hosts.json entry with its digests as bytes."""
    return {"td_hob": bytes.fromhex(host["td_hob"]),
            "acpi": [[bytes.fromhex(d) for d in triple] for triple in host["acpi"]],
            "boot_variables": [bytes.fromhex(d) for d in host["boot_variables"]],
            "td_attributes": int(host["td_attributes"], 16), "xfam": int(host["xfam"], 16)}


def release_from_log(events):
    """rtmr0_release from the Secure Boot variables of a vTPM event log."""
    var = {}
    authority = None
    for pcr, etype, _, data in events:
        if etype == 0x80000001 and pcr == 7:
            name, value = variable(data)
            var[name] = value
        elif etype == 0x800000E0:
            authority = variable(data)[1]
    (_, _, pk), = sb.check_esl(var["PK"])
    (_, _, kek), = sb.check_esl(var["KEK"])
    return sb.rtmr0_release(pk, kek, var["db"], var["dbx"], authority)


class ReferenceFiles(unittest.TestCase):
    """platforms/gcp-tdx/firmware.json and rtmr0-hosts.json: the shape
    build-image.sh copies into the release manifest, with the manifest's
    rules (non-zero digests, unique labels, the TD attributes policy, at
    most 64 RTMR0 candidates)."""

    def test_firmware(self):
        entries = load_json("firmware.json")
        self.assertTrue(entries)
        self.assertEqual(len({e["sha384"] for e in entries}), len(entries))
        for e in entries:
            # endorsement_url only where Google's endorsement is known.
            self.assertLessEqual({"sha384", "mrtd", "cfv", "source_url", "checked"}, set(e))
            self.assertLessEqual(set(e), {"sha384", "mrtd", "cfv", "source_url", "endorsement_url", "checked"})
            for k in ("sha384", "mrtd", "cfv"):
                digest48(self, e[k])
            prefix = "https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/"
            self.assertEqual(e["source_url"], prefix + e["sha384"] + ".fd")
            self.assertEqual(e.get("endorsement_url", prefix + "tdx/" + e["mrtd"] + ".binarypb"),
                             prefix + "tdx/" + e["mrtd"] + ".binarypb")
            self.assertTrue(e["checked"] and all(isinstance(c, str) and c for c in e["checked"]))

    def test_rtmr0_hosts(self):
        hosts = load_json("rtmr0-hosts.json")
        self.assertTrue(hosts)
        self.assertEqual(len({h["label"] for h in hosts}), len(hosts))
        self.assertLessEqual(sum(len(h["acpi"]) for h in hosts), 64)
        for h in hosts:
            self.assertEqual(set(h), {"label", "td_hob", "acpi", "boot_variables", "td_attributes", "xfam",
                                      "observed"})
            self.assertTrue(sb.HOST_LABEL.fullmatch(h["label"]))
            digest48(self, h["td_hob"])
            self.assertTrue(h["acpi"])
            for triple in h["acpi"]:
                self.assertEqual(len(triple), 3)
                for d in triple:
                    digest48(self, d)
            self.assertEqual(len({tuple(t) for t in h["acpi"]}), len(h["acpi"]))
            self.assertTrue(h["boot_variables"])
            for d in h["boot_variables"]:
                digest48(self, d)
            for k in ("td_attributes", "xfam"):
                self.assertTrue(re.fullmatch("[0-9a-f]{16}", h[k]), h[k])
            # crates/verifier/src/evidence/tdx.rs check_td_attributes: DEBUG
            # and the reserved bits (1..=27, 29, 32..=62) clear,
            # SEPT_VE_DISABLE (bit 28) set.
            attributes = int(h["td_attributes"], 16)
            self.assertEqual(attributes & (1 | 0x0FFFFFFE | 1 << 29 | 0x7FFFFFFF00000000), 0)
            self.assertTrue(attributes & 1 << 28)
            self.assertTrue(h["observed"] and all(isinstance(o, str) and o for o in h["observed"]))


class RtmrModel(unittest.TestCase):
    """The RTMR models against the TD quotes of the committed gcp-tdx
    reports. RTMR1 takes the GPT and the UKI's Authenticode SHA-384 from the
    vTPM log (the UKI is not committed); RTMR2 the PCR 11 EV_IPL digests,
    whose name events must be systemd-stub's; RTMR0 the template with
    the CFV of the firmware they booted (reports_firmware), the c3-standard-4
    entry of rtmr0-hosts.json and the release's Secure Boot events, which
    must equal the vTPM log's PCR 7 SHA-384 digests."""

    def setUp(self):
        self.firmware = reports_firmware()
        self.hosts = {h["label"]: host_inputs(h) for h in load_json("rtmr0-hosts.json")}
        self.cfv = bytes.fromhex(self.firmware["cfv"])

    def candidates(self, release):
        """(label, ACPI triple index) of every RTMR0 the hosts allow."""
        return {sb.rtmr0_tdx(h["td_hob"], self.cfv, release, acpi, h["boot_variables"]): (label, k)
                for label, h in self.hosts.items() for k, acpi in enumerate(h["acpi"])}

    def test_reports(self):
        reports = tdx_reports()
        self.assertEqual(len(reports), 6)
        for name in reports:
            with self.subTest(report=name):
                ev = report_evidence(name)
                q = sb.tdx_quote_fields(base64.b64decode(ev["tdx"]["quote_b64"]))
                events = sb.parse_event_log(base64.b64decode(ev["tpm"]["event_log_b64"]), sb.ALG_SHA384)
                (gpt, gpt_digest), = [(data, d) for _, t, d, data in events if t == 0x80000006]
                self.assertEqual(hashlib.sha384(gpt).digest(), gpt_digest)
                app, = [d for _, t, d, _ in events if t == 0x80000003]
                self.assertEqual(sb.rtmr1_tdx(gpt, app), q["rtmrs"][1])

                ipl = [d for pcr, t, d, _ in events if pcr == 11 and t == 0xD]
                self.assertEqual(ipl[0::2], [hashlib.sha384(n.encode() + b"\0").digest() for n in UKI_SECTIONS])
                self.assertEqual(sb._replay384(*ipl), q["rtmrs"][2])
                self.assertEqual(q["rtmrs"][3], bytes(48))

                release = release_from_log(events)
                self.assertEqual(release["secure_boot"],
                                 [d for pcr, t, d, _ in events if pcr == 7 and t == 0x80000001])
                self.assertEqual([release["db_authority"]], [d for _, t, d, _ in events if t == 0x800000E0])
                self.assertEqual(self.candidates(release).get(q["rtmrs"][0]), ("c3-standard-4", 0))
                host = self.hosts["c3-standard-4"]
                self.assertEqual((q["td_attributes"], q["xfam"]), (host["td_attributes"], host["xfam"]))
                self.assertEqual(q["mrtd"].hex(), self.firmware["mrtd"])
                self.assertEqual(sb.firmware_reference(events), [
                    "https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/%s.fd.signed"
                    % self.firmware["sha384"]])

    def test_keyless_release_is_predicted(self):
        # The keyless release's RTMR0 events come from the committed PK,
        # KEK and dbx and the manifest's uki-authenticode, as `rtmr` computes
        # them from a build.
        doc = report_doc("gcp-tdx-20261010-keyless-analyst-verify.md")
        app = bytes.fromhex(doc["manifest"]["artifacts"]["uki-authenticode"])
        read = lambda n: sb._read(os.path.join(sb.SECUREBOOT_DIR, n))  # noqa: E731
        release = sb.rtmr0_release(read("PK.der"), read("KEK.der"), sb.esl_sha256(app),
                                   sb.variable_lists(read("dbx.bin")), sb.VOPENSHELL_OWNER.bytes_le + app)
        ev = [a for a in doc["appraisals"] if a.get("role") == "primary"][0]["evidence"]
        self.assertEqual(release, release_from_log(
            sb.parse_event_log(base64.b64decode(ev["tpm"]["event_log_b64"]), sb.ALG_SHA384)))
        q = sb.tdx_quote_fields(base64.b64decode(ev["tdx"]["quote_b64"]))
        self.assertEqual(self.candidates(release).get(q["rtmrs"][0]), ("c3-standard-4", 0))

    def test_second_acpi_triple(self):
        # The boots with the second ACPI triple ran the releases of these
        # reports.
        for boot, report, rtmr0 in ACPI_1_BOOTS:
            with self.subTest(boot=boot):
                ev = report_evidence(report)
                release = release_from_log(
                    sb.parse_event_log(base64.b64decode(ev["tpm"]["event_log_b64"]), sb.ALG_SHA384))
                self.assertEqual(self.candidates(release).get(bytes.fromhex(rtmr0)), ("c3-standard-4", 1))

    def test_template_slots_change_rtmr0(self):
        ev = report_evidence(tdx_reports()[0])
        release = release_from_log(sb.parse_event_log(base64.b64decode(ev["tpm"]["event_log_b64"]),
                                                      sb.ALG_SHA384))
        h = self.hosts["c3-standard-4"]
        good = sb.rtmr0_tdx(h["td_hob"], self.cfv, release, h["acpi"][0], h["boot_variables"])
        events = sb.rtmr0_events(h["td_hob"], self.cfv, release, h["acpi"][0], h["boot_variables"])
        self.assertEqual(len(events), 15)
        self.assertEqual(sb._replay384(*events), good)
        # Secure Boot off: SecureBoot = 0 and no db authority.
        secure_boot_off = sb.variable_event(sb.EFI_GLOBAL_VARIABLE, "SecureBoot", b"\0")
        off = dict(release, secure_boot=[hashlib.sha384(secure_boot_off).digest()] + release["secure_boot"][1:])
        self.assertNotEqual(sb.rtmr0_tdx(h["td_hob"], self.cfv, off, h["acpi"][0], h["boot_variables"]), good)
        # An extra boot variable (a second disk) or another order.
        self.assertNotEqual(sb.rtmr0_tdx(h["td_hob"], self.cfv, release, h["acpi"][0],
                                         h["boot_variables"] + [bytes(48)]), good)
        self.assertNotEqual(sb.rtmr0_tdx(h["td_hob"], self.cfv, release, h["acpi"][0][::-1],
                                         h["boot_variables"]), good)
        for bad in ((release, h["acpi"][0][:2], h["boot_variables"]), (release, h["acpi"][0], []),
                    (dict(release, secure_boot=release["secure_boot"][:4]), h["acpi"][0], h["boot_variables"])):
            with self.assertRaises(sb.Error):
                sb.rtmr0_events(h["td_hob"], self.cfv, *bad)


def pe_file(sections):
    """A PE file (see minimal_pe) with the sections [(name, contents,
    VirtualSize or None for len(contents))]."""
    data, _, opt = minimal_pe([body for _, body, _ in sections])
    data = bytearray(data)
    for i, (name, body, virtual_size) in enumerate(sections):
        s = opt + 112 + 16 * 8 + 40 * i
        data[s:s + 8] = name.ljust(8, b"\0")
        struct.pack_into("<I", data, s + 8, len(body) if virtual_size is None else virtual_size)
    return bytes(data)


def stub_uki(extra=(), magic=STUB_257, order=(b".sbat", b".cmdline", b".linux", b".osrel", b".initrd", b".uname")):
    """A UKI as ukify builds it, the stub's sections first, with the
    sections `order` in file order and `extra` appended."""
    body = {b".linux": b"kernel" * 300, b".osrel": b"ID=debian\n", b".initrd": b"initrd" * 200,
            b".cmdline": b"roothash=%s panic=10\0" % hashlib.sha256(b"root").hexdigest().encode(),
            b".uname": b"6.12.90+deb13.1-amd64", b".sbat": b"sbat,1,SBAT Version\n"}
    sections = [(b".text", b"stub code" * 50, None), (b".sdmagic", magic, None), (b".pcrsig", b"{}", None)]
    return pe_file(sections + [(n, body[n], None) for n in order] + list(extra))


class StubSections(unittest.TestCase):
    """RTMR2 from a UKI: systemd-stub 257's section events."""

    def test_order_and_contents(self):
        data = stub_uki()
        got = sb.stub_sections(data)
        self.assertEqual([n for n, _ in got], UKI_SECTIONS)
        # VirtualSize bytes, not the file alignment's padding.
        self.assertEqual(dict(got)[".osrel"], b"ID=debian\n")
        self.assertEqual(sb.pe_section(data, ".uname", 4096), dict(got)[".uname"])
        want = []
        for name, contents in got:
            want += [hashlib.sha384(name.encode() + b"\0").digest(), hashlib.sha384(contents).digest()]
        self.assertEqual(sb.stub_events(got), want)
        self.assertEqual(sb.rtmr2_tdx(data), sb._replay384(*want))
        # The file order does not matter; .pcrsig and the stub's own
        # sections are not measured.
        self.assertEqual(sb.rtmr2_tdx(stub_uki(order=(b".uname", b".initrd", b".linux", b".osrel", b".sbat",
                                                      b".cmdline"))), sb.rtmr2_tdx(data))
        # The stub's string may end with its NUL terminator.
        self.assertEqual(sb.rtmr2_tdx(stub_uki(magic=STUB_257 + b"\0")), sb.rtmr2_tdx(data))
        # Every measured byte counts.
        self.assertNotEqual(sb.rtmr2_tdx(stub_uki(extra=[(b".ucode", b"microcode", None)])), sb.rtmr2_tdx(data))
        self.assertNotEqual(sb.rtmr2_tdx(stub_uki(extra=[(b".splash", b"bmp", 2)])), sb.rtmr2_tdx(data))
        self.assertEqual([n for n, _ in sb.stub_sections(stub_uki(extra=[(b".dtb", b"dtb", None),
                                                                          (b".ucode", b"ucode", None)]))],
                         [".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".dtb", ".uname", ".sbat"])

    def test_refusals(self):
        for data, reason in (
            (stub_uki(extra=[(b".profile", b"ID=second", None)]), "has a .profile section"),
            (stub_uki(extra=[(b".splash", b"bmp" * 200, 1025)]), "the .splash section has VirtualSize 1025, "
                                                                 "more than its SizeOfRawData 1024"),
            (stub_uki(extra=[(b".dtb", b"dtb", 0)]), "the .dtb section has VirtualSize 0"),
            (stub_uki(extra=[(b".linux", b"other kernel", None)]), "2 .linux sections"),
            (stub_uki(magic=b"#### LoaderInfo: systemd-stub 256.7 ####"), "not systemd-stub 257"),
            (stub_uki(magic=b"#### LoaderInfo: systemd-stub 258.1 ####"), "not systemd-stub 257"),
            (stub_uki(magic=b"#### LoaderInfo: systemd-boot 257.13 ####"), "not systemd-stub 257"),
            # The section holds the stub's string and nothing else (but
            # its NUL terminator).
            (stub_uki(magic=b"x#### LoaderInfo: systemd-stub 257.13 #### y"), "not systemd-stub 257"),
            (stub_uki(magic=b"\0#### LoaderInfo: systemd-stub 257.13 ####"), "not systemd-stub 257"),
            (stub_uki(magic=STUB_257 + b"\n#### LoaderInfo: systemd-stub 258.1 ####"), "not systemd-stub 257"),
            (stub_uki(extra=[(b".sdmagic", STUB_257, None)]), "2 .sdmagic sections"),
            (stub_uki(extra=[(b".linux\0x", b"k", None)]), "with bytes after its NUL"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaises(sb.Error) as cm:
                    sb.rtmr2_tdx(data)
                self.assertIn(reason, str(cm.exception))
        no_magic = pe_file([(b".linux", b"kernel", None)])
        with self.assertRaises(sb.Error) as cm:
            sb.stub_sections(no_magic)
        self.assertIn("0 .sdmagic sections", str(cm.exception))
        # VirtualSize above SizeOfRawData: the loader would pad with zeros.
        data = bytearray(stub_uki())
        headers = sb.section_headers(bytes(data))
        i = [h[0] for h in headers].index(b".initrd\0")
        struct.pack_into("<I", data, 0x84 + 20 + 240 + 40 * i + 8, headers[i][2] + 1)
        with self.assertRaises(sb.Error) as cm:
            sb.rtmr2_tdx(bytes(data))
        self.assertIn("the .initrd section has VirtualSize %d, more than its SizeOfRawData %d"
                      % (headers[i][2] + 1, headers[i][2]), str(cm.exception))
        # A section past the end of the file.
        data = bytearray(stub_uki())
        struct.pack_into("<I", data, 0x84 + 20 + 240 + 40 * i + 20, len(data) - 10)
        with self.assertRaises(sb.Error) as cm:
            sb.rtmr2_tdx(bytes(data))
        self.assertIn("the .initrd section ends past the end of the file", str(cm.exception))

    def test_rtmr1(self):
        gpt, app = b"GPT" * 30, hashlib.sha384(b"uki").digest()
        h = lambda b: hashlib.sha384(b).digest()  # noqa: E731
        want = bytes(48)
        for d in (h(b"Calling EFI Application from Boot Option"), h(b"\0\0\0\0"), h(gpt), app,
                  h(b"Exit Boot Services Invocation"), h(b"Exit Boot Services Returned with Success")):
            want = h(want + d)
        self.assertEqual(sb.rtmr1_tdx(gpt, app), want)


def gpt_disk(path):
    """A raw disk with the build's three partitions (see Disk)."""
    types = [sb.GPT_ESP, sb.GPT_ROOT_X86_64, sb.GPT_ROOT_X86_64_VERITY]
    entries = bytearray(128 * 128)
    for i, t in enumerate(types):
        struct.pack_into("<16s16sQQ", entries, 128 * i, t.bytes_le, uuid.UUID(int=i + 1).bytes_le,
                         2048 * (i + 1), 2048 * (i + 1) + 7)
    header = bytearray(512)
    header[:8] = b"EFI PART"
    struct.pack_into("<QII", header, 72, 2, 128, 128)
    with open(path, "wb") as f:
        f.write(bytes(512) + bytes(header) + bytes(entries))


class RtmrCommand(unittest.TestCase):
    """`secureboot.py rtmr`: what build-image.sh writes into release.json."""

    def test_command(self):
        with tempfile.TemporaryDirectory() as d:
            uki_path, disk = os.path.join(d, "uki.efi"), os.path.join(d, "disk.raw")
            with open(uki_path, "wb") as f:
                f.write(stub_uki())
            gpt_disk(disk)
            cmd = [sys.executable, "-I", os.path.join(HERE, "secureboot.py"), "rtmr", "--uki", uki_path,
                   "--disk", disk]
            run = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual((run.returncode, run.stderr), (0, ""))
            out = json.loads(run.stdout)
            data = stub_uki()
            app = sb.authenticode_sha256(data)
            read = lambda n: sb._read(os.path.join(sb.SECUREBOOT_DIR, n))  # noqa: E731
            release = sb.rtmr0_release(read("PK.der"), read("KEK.der"), sb.esl_sha256(app),
                                       sb.variable_lists(read("dbx.bin")), sb.VOPENSHELL_OWNER.bytes_le + app)
            self.assertEqual(out, {
                "rtmr1": sb.rtmr1_tdx(sb.gpt_event(disk), sb.authenticode_sha384(data)).hex(),
                "rtmr2": sb.rtmr2_tdx(data).hex(),
                "uki_authenticode_sha384": sb.authenticode_sha384(data).hex(),
                "rtmr0": {"secure_boot": [x.hex() for x in release["secure_boot"]],
                          "db_authority": release["db_authority"].hex()},
            })
            self.assertEqual(list(out), ["rtmr1", "rtmr2", "uki_authenticode_sha384", "rtmr0"])
            # SecureBoot = 1, and the db authority is the UKI's db entry.
            self.assertEqual(out["rtmr0"]["secure_boot"][0], hashlib.sha384(
                sb.variable_event(sb.EFI_GLOBAL_VARIABLE, "SecureBoot", b"\x01")).hexdigest())
            self.assertEqual(out["rtmr0"]["db_authority"], hashlib.sha384(sb.variable_event(
                sb.EFI_IMAGE_SECURITY_DATABASE, "db", sb.VOPENSHELL_OWNER.bytes_le + app)).hexdigest())
            # The manifest's artifacts must be this build's.
            release_json = os.path.join(d, "release.json")
            with open(release_json, "w", encoding="utf-8") as f:
                json.dump({"artifacts": sb.artifacts(uki_path)}, f)
            run = subprocess.run(cmd + ["--release", release_json], capture_output=True, text=True)
            self.assertEqual((run.returncode, json.loads(run.stdout)), (0, out))
            with open(release_json, "w", encoding="utf-8") as f:
                json.dump({"artifacts": dict(sb.artifacts(uki_path), **{"uki-authenticode": "00" * 32})}, f)
            run = subprocess.run(cmd + ["--release", release_json], capture_output=True, text=True)
            self.assertEqual((run.returncode, run.stdout), (1, ""))
            self.assertIn("artifacts['uki-authenticode']", run.stderr)
            # A UKI the model does not cover is refused.
            with open(uki_path, "wb") as f:
                f.write(stub_uki(extra=[(b".profile", b"ID=2", None)]))
            run = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual((run.returncode, run.stdout), (1, ""))
            self.assertIn("has a .profile section", run.stderr)


def tdvf_image(sections, entries=None, metadata=None, size=0x8000):
    """A TDVF image of `size` bytes with the TDX metadata `sections` ([(data
    offset, raw size, GPA, memory size, type, attributes)]) at 0x2000 and
    OVMF's GUIDed table at the end, before the 32 bytes of the reset vector.
    `entries` replaces the table's entries (bytes), `metadata` the
    metadata's header."""
    fw = bytearray(hashlib.sha384(b"%d" % i).digest()[i % 48] for i in range(size))
    meta = (metadata or struct.pack("<4sIII", b"TDVF", 16 + 32 * len(sections), 1, len(sections))) + \
        b"".join(struct.pack("<IIQQII", *s) for s in sections)
    fw[0x2000:0x2000 + len(meta)] = meta
    if entries is None:
        entries = [struct.pack("<IH", size - 0x2000, 22) + sb.TDX_METADATA_OFFSET.bytes_le]
    table = b"".join(entries)
    footer = struct.pack("<H", len(table) + 18) + sb.OVMF_TABLE_FOOTER.bytes_le
    fw[size - 32 - len(footer) - len(table):size - 32] = table + footer
    return bytes(fw)


def mrtd_of(fw, sections):
    """MRTD written out for the tests: TDH.MEM.PAGE.ADD per page, and per
    page of an MR.EXTEND section 16 TDH.MR.EXTEND of 256 bytes."""
    h = hashlib.sha384()
    for offset, raw, gpa, size, _, attributes in sections:
        data = fw[offset:offset + raw] + bytes(size - raw)
        for p in range(0, size, 4096):
            h.update(b"MEM.PAGE.ADD\0\0\0\0" + struct.pack("<Q", gpa + p) + bytes(104))
            for c in range(0, 4096, 256) if attributes & 1 else ():
                h.update(b"MR.EXTEND" + bytes(7) + struct.pack("<Q", gpa + p + c) + bytes(104))
                h.update(data[p + c:p + c + 256])
    return h.digest()


class Tdvf(unittest.TestCase):
    """The TDX firmware: TDVF metadata, MRTD and the CFV digest."""

    SECTIONS = [(0x1000, 0x7000, 0xFFFF9000, 0x7000, 0, 1), (0, 0x1000, 0xFFFF8000, 0x1000, 1, 0),
                (0, 0, 0x809000, 0x2000, 2, 0), (0, 0, 0x800000, 0x1000, 3, 0)]

    def test_synthetic_image(self):
        fw = tdvf_image(self.SECTIONS)
        got = sb.firmware(fw, hashlib.sha384(fw).hexdigest())
        self.assertEqual(got["mrtd"], mrtd_of(fw, self.SECTIONS).hex())
        self.assertEqual(got["cfv"], hashlib.sha384(fw[:0x1000]).hexdigest())
        self.assertEqual([s["type"] for s in got["sections"]], ["BFV", "CFV", "TD_HOB", "TEMP_MEM"])
        self.assertEqual(got["sections"][0], {"type": "BFV", "attributes": 1, "data_offset": 0x1000,
                                              "raw_size": 0x7000, "address": 0xFFFF9000, "memory_size": 0x7000})
        # A byte of the BFV changes MRTD, not the CFV; a byte of the CFV the
        # reverse.
        for offset, field in ((0x5000, "mrtd"), (0x10, "cfv")):
            other = bytearray(fw)
            other[offset] ^= 1
            changed = sb.firmware(bytes(other), hashlib.sha384(bytes(other)).hexdigest())
            self.assertEqual({k for k in ("mrtd", "cfv") if changed[k] != got[k]}, {field})
        # The section order is part of MRTD.
        swapped = [self.SECTIONS[1], self.SECTIONS[0]] + self.SECTIONS[2:]
        fw2 = tdvf_image(swapped)
        self.assertEqual(sb.tdvf_mrtd(fw2, sb.tdvf_sections(fw2)).hex(), mrtd_of(fw2, swapped).hex())
        # Other entries in the GUIDed table are skipped.
        other = struct.pack("<16sH", b"x" * 16, 18 + 16) + uuid.UUID(int=7).bytes_le
        fw3 = tdvf_image(self.SECTIONS, entries=[struct.pack("<IH", 0x6000, 22) + sb.TDX_METADATA_OFFSET.bytes_le,
                                                 other])
        self.assertEqual(sb.tdvf_sections(fw3), sb.tdvf_sections(fw))

    def test_refusals(self):
        fw = tdvf_image(self.SECTIONS)
        with self.assertRaises(sb.Error) as cm:
            sb.firmware(fw, "00" * 48)
        self.assertIn("the firmware's SHA-384 is %s, not %s" % (hashlib.sha384(fw).hexdigest(), "00" * 48),
                      str(cm.exception))
        with self.assertRaises(sb.Error) as cm:
            sb.firmware(fw, hashlib.sha384(fw).hexdigest().upper())
        self.assertIn("is not 96 lowercase hex digits", str(cm.exception))
        s = self.SECTIONS
        entry = struct.pack("<IH", 0x6000, 22) + sb.TDX_METADATA_OFFSET.bytes_le
        for image, reason in (
            (fw[:-48] + bytes(16) + fw[-32:], "no OVMF GUIDed table"),
            (tdvf_image(s, entries=[]), "0 TDX metadata offset entries"),
            (tdvf_image(s, entries=[entry, entry]), "2 TDX metadata offset entries"),
            (tdvf_image(s, entries=[struct.pack("<HH", 0x6000, 20) + sb.TDX_METADATA_OFFSET.bytes_le]),
             "expected 1 of 4 bytes"),
            (tdvf_image(s, entries=[struct.pack("<IH", 0x9000, 22) + sb.TDX_METADATA_OFFSET.bytes_le]),
             "points outside the image"),
            (tdvf_image(s, entries=[struct.pack("<IH", 0x6000, 0xFFFF) + sb.TDX_METADATA_OFFSET.bytes_le]),
             "an entry of invalid length"),
            (tdvf_image(s, metadata=struct.pack("<4sIII", b"TDVX", 144, 1, 4)), "no TDVF metadata"),
            (tdvf_image(s, metadata=struct.pack("<4sIII", b"TDVF", 144, 2, 4)), "no TDVF metadata"),
            (tdvf_image(s, metadata=struct.pack("<4sIII", b"TDVF", 145, 1, 4)), "TDVF metadata of 145 bytes"),
            (tdvf_image(s[:1]), "with 1 sections"),
            (tdvf_image(s[:3] + [(0, 0, 0x800000, 0x1000, 4, 0)]), "type 4, not one of"),
            (tdvf_image(s[:3] + [(0, 0, 0x800000, 0x1000, 3, 2)]), "attributes 0x2"),
            (tdvf_image(s[:3] + [(0, 0, 0x800800, 0x1000, 3, 0)]), "is not whole pages"),
            (tdvf_image(s[:3] + [(0, 0, 0x800000, 0x1800, 3, 0)]), "is not whole pages"),
            (tdvf_image(s[:3] + [(0, 0, 0x800000, 0, 3, 0)]), "is not whole pages"),
            (tdvf_image([s[0], (0, 0x2000, 0xFFFF8000, 0x1000, 1, 0)] + s[2:]), "do not fit"),
            (tdvf_image([s[0], (0x7000, 0x2000, 0xFFFF8000, 0x2000, 1, 0)] + s[2:]), "do not fit"),
            (tdvf_image([s[0], (0, 0, 0xFFFF8000, 0x1000, 1, 0)] + s[2:]), "a CFV section with 0 bytes"),
            (tdvf_image(s[:2] + [(0, 0x1000, 0x809000, 0x2000, 2, 0)] + s[3:]), "a TD_HOB section with 4096"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaises(sb.Error) as cm:
                    sb.firmware(image, hashlib.sha384(image).hexdigest())
                self.assertIn(reason, str(cm.exception))
        two_cfv = tdvf_image(s + [(0, 0x1000, 0xFFFF7000, 0x1000, 1, 0)])
        with self.assertRaises(sb.Error) as cm:
            sb.firmware(two_cfv, hashlib.sha384(two_cfv).hexdigest())
        self.assertIn("2 CFV sections", str(cm.exception))
        big = bytes(sb.MAX_FIRMWARE + 1)
        with self.assertRaises(sb.Error) as cm:
            sb.firmware(big, hashlib.sha384(big).hexdigest())
        self.assertIn("more than", str(cm.exception))

    def test_command(self):
        fw = tdvf_image(self.SECTIONS)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "fw.fd")
            with open(path, "wb") as f:
                f.write(fw)
            cmd = [sys.executable, "-I", os.path.join(HERE, "secureboot.py"), "firmware", path, "--expect-sha384"]
            run = subprocess.run(cmd + [hashlib.sha384(fw).hexdigest()], capture_output=True, text=True)
            self.assertEqual((run.returncode, run.stderr), (0, ""))
            self.assertEqual(json.loads(run.stdout), sb.firmware(fw, hashlib.sha384(fw).hexdigest()))
            run = subprocess.run(cmd + [hashlib.sha384(b"other").hexdigest()], capture_output=True, text=True)
            self.assertEqual((run.returncode, run.stdout), (1, ""))
            self.assertIn("secureboot.py: the firmware's SHA-384 is", run.stderr)

    def test_google_firmware(self):
        """Google's TDVF binaries named in VOS_TDVF_FD give firmware.json's
        MRTD and CFV (the binaries are not committed)."""
        paths = [p for p in os.environ.get("VOS_TDVF_FD", "").split(os.pathsep) if p]
        if not paths:
            self.skipTest("VOS_TDVF_FD names no TDVF binary")
        entries = {e["sha384"]: e for e in load_json("firmware.json")}
        for path in paths:
            with self.subTest(path=path):
                fw = sb._read(path)
                entry = entries.get(hashlib.sha384(fw).hexdigest())
                self.assertIsNotNone(entry, "%s is not in firmware.json" % path)
                got = sb.firmware(fw, entry["sha384"])
                self.assertEqual((got["mrtd"], got["cfv"]), (entry["mrtd"], entry["cfv"]))
                self.assertEqual([s["type"] for s in got["sections"]].count("BFV"), 1)


def ccel_event(index, etype, digest, data, algs=((0x000C, 48),)):
    """A TCG_PCR_EVENT2 with `digest` in the SHA-384 slot (zeros in the
    others)."""
    out = struct.pack("<III", index, etype, len(algs))
    for alg, size in algs:
        out += struct.pack("<H", alg) + (digest if alg == 0x000C else bytes(size))
    return out + struct.pack("<I", len(data)) + data


def spec_id_event(index=1, algs=((0x000C, 48),), vendor=b"", signature=b"Spec ID Event03\0"):
    body = signature + struct.pack("<IBBBBI", 0, 0, 2, 0, 2, len(algs)) + \
        b"".join(struct.pack("<HH", a, s) for a, s in algs) + bytes([len(vendor)]) + vendor
    return struct.pack("<II", index, 3) + bytes(20) + struct.pack("<I", len(body)) + body


def sp800_155(locator):
    s = lambda b: bytes([len(b)]) + b  # noqa: E731
    return (b"SP800-155 Event3" + struct.pack("<I", 11129) + bytes(16) + s(b"Google, Inc.\0")
            + s(b"Google Compute Engine\0") + s(b"\0") + s(b"Google, Inc.\0") + struct.pack("<I", 11129)
            + s(b"2.7\0") + struct.pack("<II", 1, len(locator)) + locator + struct.pack("<II", 0, 0))


def ccel_of_report(name, firmware, host, laml=0x10000):
    """The CCEL the model says the boot of the report `name` has: the
    report's vTPM digests for the events the vTPM also has, `host`'s TD HOB
    and `firmware`'s CFV. Returns (CCEL log area, the report's quote)."""
    ev = report_evidence(name)
    events = sb.parse_event_log(base64.b64decode(ev["tpm"]["event_log_b64"]), sb.ALG_SHA384)
    h = lambda b: hashlib.sha384(b).digest()  # noqa: E731
    url = b"https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/%s.fd.signed\0" % firmware["sha384"].encode()
    log = spec_id_event() + ccel_event(0, 3, bytes(48), sp800_155(url))
    log += ccel_event(1, 0x8000000B, bytes.fromhex(host["td_hob"]), b"\x09TdxTable\0" + struct.pack("<Q", 1))
    log += ccel_event(1, 0x8000000A, bytes.fromhex(firmware["cfv"]),
                      b"\x29Fv(48DB5E17-707C-472D-91CD-1613E7EF51B0)\0" + struct.pack("<QQ", 0xFFE00000, 0x20000))
    for pcr, etype, digest, data in events:
        if pcr == 7 and etype == 0x80000001:
            log += ccel_event(1, etype, digest, data)
    log += ccel_event(1, 4, h(b"\0" * 4), b"\0" * 4)
    for pcr, etype, digest, data in events:
        if pcr == 1 and etype in (0xA, 0x80000002):
            log += ccel_event(1, etype, digest, data)
    log += ccel_event(2, 0x80000007, h(sb.CALLING_EFI_APPLICATION), sb.CALLING_EFI_APPLICATION)
    log += ccel_event(2, 4, h(b"\0" * 4), b"\0" * 4)
    for pcr, etype, digest, data in events:
        if etype in (0x80000006, 0x80000003):
            log += ccel_event(2, etype, digest, data)
    for pcr, etype, digest, data in events:
        if etype == 0x800000E0:
            log += ccel_event(1, etype, digest, data)
    for pcr, etype, digest, data in events:
        if pcr == 11 and etype == 0xD:
            log += ccel_event(3, etype, digest, data)
    for action in (sb.EXIT_BOOT_SERVICES_INVOCATION, sb.EXIT_BOOT_SERVICES_SUCCESS):
        log += ccel_event(2, 0x80000007, h(action), action)
    return log + b"\xff" * (laml - len(log)), base64.b64decode(ev["tdx"]["quote_b64"])


# One rule for the label of an RTMR0 host entry wherever one is checked: the
# manifest (crates/protocol/src/manifest.rs, whose test has the same labels
# but _c3 and the final newline), scripts/lib/build-checks.sh
# tdx_hosts_problem (scripts/test-build-checks.sh runs these labels through
# it and through HOST_LABEL), record-golden.sh --add-host, and HOST_LABEL
# here. (label, accepted)
HOST_LABEL_VECTORS = (
    ("c3-standard-4", True),
    ("C3_v2.acpi-b", True),
    ("8", True),
    ("a" * 64, True),
    ("", False),
    ("-c3", False),
    (".c3", False),
    ("_c3", False),
    ("c3 standard", False),
    ("c3/standard", False),
    ("c3\nx", False),
    ("c3-standard-4\n", False),
    ("c3-é", False),
    ("a" * 65, False),
)


def encode_ccel(events):
    """A SHA-384-only CCEL (the used part) of parse_ccel's events."""
    return spec_id_event() + b"".join(ccel_event(*e) for e in events)


def secure_boot_off(events):
    """`events` with RTMR0's SecureBoot event as GCE's firmware measures it
    with Secure Boot off (SecureBoot = 0)."""
    i = [i for i, e in enumerate(events) if e[0] == 1][2]
    data = sb.variable_event(sb.EFI_GLOBAL_VARIABLE, "SecureBoot", b"\0")
    return events[:i] + [(1, events[i][1], hashlib.sha384(data).digest(), data)] + events[i + 1:]


class Ccel(unittest.TestCase):
    """The CCEL parser, the replay and the RTMR0 template's slots."""

    def setUp(self):
        self.firmware = reports_firmware()
        self.host, = [h for h in load_json("rtmr0-hosts.json") if h["label"] == "c3-standard-4"]
        self.log, self.quote = ccel_of_report("gcp-tdx-20261010-keyless-analyst-verify.md", self.firmware, self.host)

    def small(self, *events, tail=b"\xff" * 64):
        return spec_id_event() + b"".join(events) + tail

    def refused(self, log, reason, area=False):
        with self.assertRaises(sb.Error) as cm:
            sb.parse_ccel(log, area)
        self.assertIn(reason, str(cm.exception))

    def test_model_ccel_replays_to_the_quote(self):
        events, used = sb.parse_ccel(self.log, area=True)
        self.assertEqual(self.log[used:], b"\xff" * (len(self.log) - used))
        self.assertEqual(sb.parse_ccel(self.log[:used]), (events, used))
        self.assertEqual(sb.parse_ccel(self.log[:used], area=True), (events, used))
        # The used part, as evidence carries it, has no filler.
        self.refused(self.log, "the used part of a log has no 0xFF filler")
        q = sb.tdx_quote_fields(self.quote)
        self.assertEqual(sb.replay_ccel(events), q["rtmrs"])
        self.assertEqual(len([e for e in events if e[0] == 1]), 15)
        slots = sb.rtmr0_slots(events)
        entry = sb.host_entry("c3-standard-4", slots, q)
        want = {k: v for k, v in self.host.items() if k != "observed"}
        self.assertEqual(entry, dict(want, acpi=want["acpi"][:1]))
        self.assertEqual(sb.firmware_reference(events), [
            "https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/%s.fd.signed" % self.firmware["sha384"]])
        self.assertEqual(slots["cfv"].hex(), self.firmware["cfv"])

    def test_parser(self):
        h = hashlib.sha384(b"x").digest()
        log = self.small(ccel_event(1, 4, h, b"\0\0\0\0"), ccel_event(4, 0xD, h, b"ends in \xff"))
        events, used = sb.parse_ccel(log, area=True)
        self.assertEqual(events, [(1, 4, h, b"\0\0\0\0"), (4, 0xD, h, b"ends in \xff")])
        self.assertEqual(used, len(log) - 64)
        self.assertEqual(sb.replay_ccel(events)[3], hashlib.sha384(bytes(48) + h).digest())
        # Another bank next to SHA-384, in the Spec ID's order; PCRIndex 0.
        two = ((0x000B, 32), (0x000C, 48))
        log = spec_id_event(index=0, algs=two, vendor=b"ab") + ccel_event(2, 5, h, b"x", algs=two)
        self.assertEqual(sb.parse_ccel(log), ([(2, 5, h, b"x")], len(log)))
        with self.assertRaises(sb.Error) as cm:
            sb.parse_ccel(spec_id_event(algs=two) + ccel_event(2, 5, h, b"x", algs=two[::-1]))
        self.assertIn("a digest of algorithm 0xc where 0xb is due", str(cm.exception))
        # The limit on events.
        many = self.small(*[ccel_event(1, 5, h, b"")] * sb.MAX_CCEL_EVENTS)
        self.assertEqual(len(sb.parse_ccel(many, area=True)[0]), sb.MAX_CCEL_EVENTS)
        for area in (False, True):
            self.refused(self.small(*[ccel_event(1, 5, h, b"")] * (sb.MAX_CCEL_EVENTS + 1)), "more than 4096 events",
                         area)

    def test_log_area_end(self):
        """As the verifier's used_len: the events of a log area end at an MR
        index 0xFFFFFFFF or where fewer than 4 bytes remain, and only 0xFF
        follows. The used part (parse) ends with its last event."""
        h = hashlib.sha384(b"x").digest()
        good = ccel_event(2, 5, h, b"action")
        log = spec_id_event() + good
        for k in (0, 1, 2, 3, 4, 5, 64):
            with self.subTest(filler=k):
                self.assertEqual(sb.parse_ccel(log + b"\xff" * k, area=True), ([(2, 5, h, b"action")], len(log)))
                if k:
                    self.refused(log + b"\xff" * k, "the used part of a log has no 0xFF filler")
        self.assertEqual(sb.parse_ccel(log), ([(2, 5, h, b"action")], len(log)))
        for tail in (b"\0", b"\xff\xfe", b"\xff\xff\0", b"\xff\xff\xff\xff\0", b"\xff" * 8 + b"\0" + b"\xff" * 7):
            with self.subTest(tail=tail):
                self.refused(log + tail, "bytes other than 0xFF after the last event (at %d)" % len(log), area=True)
                self.refused(log + tail, "bytes after the last event (at %d)" % len(log))

    def test_refusals(self):
        """Refused in a log area and in the used part alike."""
        h = hashlib.sha384(b"x").digest()
        good = ccel_event(2, 5, h, b"action")
        for log, reason in (
            (b"", "truncated"),
            (spec_id_event(signature=b"Spec ID Event02\0"), "no Spec ID event"),
            (spec_id_event(index=2), "no Spec ID event"),
            (b"\x01\0\0\0\x04\0\0\0" + spec_id_event()[8:], "no Spec ID event"),
            (spec_id_event()[:8] + b"\x01" + spec_id_event()[9:], "no Spec ID event"),
            (spec_id_event(algs=((0x000B, 32),)), "without SHA-384"),
            (spec_id_event(algs=((0x000C, 48), (0x000C, 48))), "with one twice"),
            (spec_id_event(algs=((0x000C, 32),)), "without SHA-384"),
            (spec_id_event(algs=()), "with 0 algorithms"),
            (spec_id_event(algs=((0x000C, 48),) * 9), "with 9 algorithms"),
            (spec_id_event(algs=((0x000B, 0), (0x000C, 48))), "gives algorithm 0xb a zero digest size"),
            (spec_id_event(vendor=b"v")[:-1], "no Spec ID event"),
            (spec_id_event(vendor=b"vv")[:64] + b"\x01vv", "a Spec ID event of 35 bytes with 1 algorithms"),
            (self.small(ccel_event(1, 5, h, b"", algs=((0x000C, 48), (0x000B, 32)))), "2 digests, the Spec ID"),
            (self.small(ccel_event(0, 5, h, b"")), "in MR index 0, not an RTMR"),
            (self.small(ccel_event(5, 5, h, b"")), "in MR index 5, not an RTMR"),
            (self.small(ccel_event(0, 3, h, b"")), "an EV_NO_ACTION event with a digest"),
            (self.small(ccel_event(5, 3, bytes(48), b"")), "an EV_NO_ACTION event with a digest or MR index 5"),
            (self.small(good[:-10] + struct.pack("<I", 1 << 30) + b"action", tail=b""), "truncated"),
            (self.small(good, tail=b"\0\0\0\0"), "truncated"),
            (bytes(sb.MAX_CCEL + 1), "more than 1048576"),
        ):
            for area in (False, True):
                with self.subTest(reason=reason, n=len(log), area=area):
                    self.refused(log, reason, area)
        # Every truncation inside the last event.
        log = self.small(good, good, tail=b"")
        for n in range(len(log) - len(good) + 1, len(log)):
            for area in (False, True):
                with self.assertRaises(sb.Error):
                    sb.parse_ccel(log[:n], area)
        # A flipped digest byte parses, and no longer replays to the quote.
        events, _ = sb.parse_ccel(self.log, area=True)
        i = self.log.index(bytes.fromhex(self.host["acpi"][0][1]))
        flipped = self.log[:i] + bytes([self.log[i] ^ 1]) + self.log[i + 1:]
        replayed = sb.replay_ccel(sb.parse_ccel(flipped, area=True)[0])
        self.assertNotEqual(replayed[0], sb.replay_ccel(events)[0])
        self.assertEqual(replayed[1:], sb.replay_ccel(events)[1:])

    def test_template_refusals(self):
        events, _ = sb.parse_ccel(self.log, area=True)
        rtmr0 = [i for i, e in enumerate(events) if e[0] == 1]
        auth = rtmr0[-1]
        acpi = [i for i in rtmr0 if events[i][1] == 0xA]

        def without(*drop):
            return [e for i, e in enumerate(events) if i not in drop]

        self.assertEqual(events[rtmr0[2]][2], sb.SECURE_BOOT_ENABLED)
        self.assertEqual(sb.SECURE_BOOT_ENABLED.hex()[:16], "2cded0c6f453d4c6")
        for evs, reason in (
            (events + [events[auth]] * 2, "RTMR0 has 3 EV_EFI_VARIABLE_AUTHORITY events"),
            (without(auth), "RTMR0 has 0 EV_EFI_VARIABLE_AUTHORITY events"),
            (without(*[i for i in rtmr0 if events[i][1] == 0x80000002]),
             "RTMR0 has 12 events; the template has at least 13"),
            (without(acpi[0]), "RTMR0 event 11 is EV_EFI_VARIABLE_BOOT where the template has "
                               "EV_PLATFORM_CONFIG_FLAGS"),
            (without(rtmr0[0]), "RTMR0 event 1 is EV_EFI_PLATFORM_FIRMWARE_BLOB2 where"),
            ([e if i != rtmr0[7] else (1, 4, bytes(48), b"\0\0\0\0") for i, e in enumerate(events)],
             "RTMR0's separator is not SHA-384(00000000)"),
            (secure_boot_off(events), "RTMR0's first Secure Boot event is not SecureBoot = 1 (SHA-384 "
                                      "2cded0c6f453d4c6...)"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaises(sb.Error) as cm:
                    sb.rtmr0_slots(evs)
                self.assertIn(reason, str(cm.exception))
        with self.assertRaises(sb.Error) as cm:
            sb.host_entry("C3 standard", sb.rtmr0_slots(events), sb.tdx_quote_fields(self.quote))
        self.assertIn("host label 'C3 standard' is not 1 to 64 ASCII letters", str(cm.exception))

    def test_host_labels(self):
        """host_entry takes the labels the manifest takes (HOST_LABEL_VECTORS)
        and refuses the others."""
        events, _ = sb.parse_ccel(self.log, area=True)
        slots, q = sb.rtmr0_slots(events), sb.tdx_quote_fields(self.quote)
        for label, ok in HOST_LABEL_VECTORS:
            with self.subTest(label=label):
                self.assertEqual(bool(sb.HOST_LABEL.fullmatch(label)), ok)
                if ok:
                    self.assertEqual(sb.host_entry(label, slots, q)["label"], label)
                else:
                    with self.assertRaises(sb.Error) as cm:
                        sb.host_entry(label, slots, q)
                    self.assertIn("host label %r is not 1 to 64 ASCII letters, digits, '.', '_' and '-' starting "
                                  "with a letter or digit" % label, str(cm.exception))

    def test_quote_fields(self):
        q = sb.tdx_quote_fields(self.quote)
        self.assertEqual((q["td_attributes"], q["xfam"]), (0x10000000, 0x602E7))
        self.assertEqual(q["mrtd"].hex(), self.firmware["mrtd"])
        for bad in (self.quote[:631], b"\x03" + self.quote[1:], self.quote[:4] + b"\0\0\0\0" + self.quote[8:]):
            with self.assertRaises(sb.Error):
                sb.tdx_quote_fields(bad)

    def run_ccel(self, *args):
        return subprocess.run([sys.executable, "-I", os.path.join(HERE, "secureboot.py"), "ccel"] + list(args),
                              capture_output=True, text=True)

    def test_command(self):
        events, used = sb.parse_ccel(self.log, area=True)
        slots = sb.rtmr0_slots(events)
        want = {k: v for k, v in self.host.items() if k != "observed"}
        want["acpi"] = want["acpi"][:1]
        with tempfile.TemporaryDirectory() as d:
            evidence, ccel, quote, release = (os.path.join(d, n) for n in ("ev.json", "CCEL", "quote.bin",
                                                                           "release.json"))

            def write(path, data):
                with open(path, "wb") as f:
                    f.write(data)

            def write_evidence(log, q=self.quote):
                write(evidence, json.dumps({"tdx": {"quote_b64": base64.b64encode(q).decode(),
                                                    "ccel_b64": base64.b64encode(log).decode()}}).encode())

            def write_release(rtmr0):
                write(release, json.dumps({"tdx": {"rtmr0": rtmr0}}).encode())

            write_evidence(self.log[:used])
            write(ccel, self.log)
            write(quote, self.quote)
            ref = {"cfv": slots["cfv"].hex(), "secure_boot": [x.hex() for x in slots["secure_boot"]],
                   "db_authority": slots["db_authority"].hex()}
            write_release(ref)

            for args in ((evidence,), (ccel, "--quote", quote)):
                with self.subTest(args=args):
                    run = self.run_ccel(*args + ("--release", release, "--host-entry", "c3-standard-4"))
                    self.assertEqual((run.returncode, run.stderr), (0, ""))
                    self.assertEqual(json.loads(run.stdout), want)
                    # Without --release the release's slots would go unchecked.
                    run = self.run_ccel(*args + ("--host-entry", "c3-standard-4"))
                    self.assertEqual((run.returncode, run.stdout), (1, ""))
                    self.assertIn("--host-entry needs --release", run.stderr)
                    run = self.run_ccel(*args)
                    self.assertEqual((run.returncode, run.stderr), (0, ""))
            run = self.run_ccel(evidence, "--release", release)
            self.assertEqual((run.returncode, run.stderr), (0, ""))
            self.assertIn("RTMR0 replayed %s, quoted %s\n" % ((sb.tdx_quote_fields(self.quote)["rtmrs"][0].hex(),) * 2),
                          run.stdout)
            self.assertIn("release slots: as in %s" % release, run.stdout)
            self.assertIn("%d events in %d bytes" % (len(events), used), run.stdout)

            # Secure Boot off: no host entry, even from a log that replays
            # to its quote and a release that has its slots.
            off = secure_boot_off(events)
            off_quote = bytearray(self.quote)
            off_quote[376:424] = sb.replay_ccel(off)[0]
            write_evidence(encode_ccel(off), bytes(off_quote))
            off_sb = [e[2] for e in off if e[0] == 1][2]
            write_release(dict(ref, secure_boot=[off_sb.hex()] + ref["secure_boot"][1:]))
            run = self.run_ccel(evidence, "--release", release, "--host-entry", "c3-standard-4")
            self.assertEqual((run.returncode, run.stdout), (1, ""))
            self.assertIn("RTMR0's first Secure Boot event is not SecureBoot = 1", run.stderr)
            run = self.run_ccel(evidence, "--release", release)
            self.assertEqual(run.returncode, 1)
            self.assertIn("RTMR0 does not follow the template: RTMR0's first Secure Boot event", run.stdout)
            write_evidence(self.log[:used])

            # A release slot that differs is not a host difference.
            write_release(dict(ref, secure_boot=ref["secure_boot"][:3] + ["11" * 48] + ref["secure_boot"][4:]))
            run = self.run_ccel(evidence, "--release", release, "--host-entry", "c3-standard-4")
            self.assertEqual((run.returncode, run.stdout), (1, ""))
            self.assertIn("the release's slots secure_boot[3] (db) differ from", run.stderr)
            run = self.run_ccel(evidence, "--release", release)
            self.assertEqual(run.returncode, 1)
            self.assertIn("release slots: secure_boot[3] (db) differ from", run.stdout)
            write_release(ref)

            # Evidence carries the used part of the log, without filler.
            write_evidence(self.log)
            run = self.run_ccel(evidence)
            self.assertEqual((run.returncode, run.stdout), (1, ""))
            self.assertIn("the used part of a log has no 0xFF filler", run.stderr)
            # The sizes the verifier allows in evidence: the quote at most
            # 16 KiB, as a file too, and the CCEL at most 256 KiB.
            write(quote, self.quote.ljust(sb.MAX_TDX_QUOTE, b"\0"))
            run = self.run_ccel(ccel, "--quote", quote)
            self.assertEqual((run.returncode, run.stderr), (0, ""))
            write(quote, self.quote.ljust(sb.MAX_TDX_QUOTE + 1, b"\0"))
            run = self.run_ccel(ccel, "--quote", quote)
            self.assertEqual((run.returncode, run.stdout), (1, ""))
            self.assertIn("%s has more than 16384 bytes" % quote, run.stderr)
            for log, q, reason in (
                (self.log[:used], self.quote.ljust(sb.MAX_TDX_QUOTE + 1, b"\0"),
                 "tdx.quote_b64 has 16385 bytes, more than 16384"),
                (self.log[:used].ljust(sb.MAX_CCEL_BYTES + 1, b"\0"), self.quote,
                 "tdx.ccel_b64 has 262145 bytes, more than 262144"),
            ):
                with self.subTest(reason=reason):
                    write_evidence(log, q)
                    run = self.run_ccel(evidence)
                    self.assertEqual((run.returncode, run.stdout), (1, ""))
                    self.assertIn(reason, run.stderr)
            write(quote, self.quote)
            write_evidence(self.log[:used])

            # A CCEL that does not replay to the quote.
            i = self.log.index(bytes.fromhex(self.host["td_hob"]))
            write(ccel, self.log[:i] + bytes([self.log[i] ^ 1]) + self.log[i + 1:])
            run = self.run_ccel(ccel, "--quote", quote, "--release", release, "--host-entry", "c3-standard-4")
            self.assertEqual((run.returncode, run.stdout), (1, ""))
            self.assertIn("the replay of the CCEL is not the quoted RTMR0", run.stderr)
            run = self.run_ccel(ccel, "--quote", quote)
            self.assertEqual(run.returncode, 1)
            self.assertIn("  DIFFERENT", run.stdout)
            # The TD attributes and XFAM are in the quote.
            run = self.run_ccel(ccel, "--release", release, "--host-entry", "c3-standard-4")
            self.assertEqual((run.returncode, run.stdout), (1, ""))
            self.assertIn("--host-entry needs the quote", run.stderr)
            # Evidence without a CCEL, and --quote with evidence.
            with open(evidence, "w", encoding="utf-8") as f:
                json.dump({"tdx": {"quote_b64": base64.b64encode(self.quote).decode()}}, f)
            run = self.run_ccel(evidence)
            self.assertEqual((run.returncode, run.stdout), (1, ""))
            self.assertIn("has no tdx.ccel_b64", run.stderr)
            run = self.run_ccel(evidence, "--quote", quote)
            self.assertIn("--quote is for a CCEL file", run.stderr)
            with open(evidence, "wb") as f:
                f.write(b"{" + b" " * sb.MAX_EVIDENCE)
            run = self.run_ccel(evidence)
            self.assertEqual((run.returncode, run.stdout), (1, ""))
            self.assertIn("has more than %d bytes" % sb.MAX_EVIDENCE, run.stderr)

    def test_release_rtmr0(self):
        events, _ = sb.parse_ccel(self.log, area=True)
        slots = sb.rtmr0_slots(events)
        ref = {"cfv": slots["cfv"].hex(), "secure_boot": [x.hex() for x in slots["secure_boot"]],
               "db_authority": slots["db_authority"].hex()}
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "release.json")
            for doc, reason in (
                ({"tdx": {"rtmr0": ref}}, None),
                ({"tdx": {"mrtd": "00"}}, "has no tdx.rtmr0"),
                ({}, "has no tdx.rtmr0"),
                ({"tdx": {"rtmr0": dict(ref, secure_boot=ref["secure_boot"][:4])}}, "does not have 5 digests"),
                ({"tdx": {"rtmr0": dict(ref, cfv=ref["cfv"].upper())}}, "tdx.rtmr0.cfv is not 96 lowercase hex"),
                ({"tdx": {"rtmr0": dict(ref, db_authority=None)}}, "tdx.rtmr0.db_authority is not 96"),
            ):
                with self.subTest(reason=reason):
                    with open(path, "w", encoding="utf-8") as f:
                        json.dump(doc, f)
                    if reason is None:
                        expected = sb.release_rtmr0(path)
                        self.assertEqual(sb.release_slot_differences(slots, expected), [])
                        expected["cfv"] = bytes(48)
                        expected["db_authority"] = bytes(48)
                        self.assertEqual(sb.release_slot_differences(slots, expected), ["cfv", "db_authority"])
                        continue
                    with self.assertRaises(sb.Error) as cm:
                        sb.release_rtmr0(path)
                    self.assertIn(reason, str(cm.exception))


class EventLog(unittest.TestCase):
    """The event log comes from the VM: hostile content must neither reach
    the terminal raw nor crash the parser with anything but Error."""

    def test_escape_sequences_are_not_printed(self):
        line = sb.describe_event(0x80000007, b"\x1b]52;c;aGk=\x07\x1b[8mhidden")
        self.assertNotIn("\x1b", line)
        self.assertNotIn("\x07", line)
        self.assertIn("\\x1b", line)
        name = "Secure\x1bBoot".encode("utf-16-le")
        event = bytes(16) + struct.pack("<QQ", 11, 1) + name + b"\x01"
        self.assertNotIn("\x1b", sb.describe_event(0x80000001, event))
        self.assertIn("malformed", sb.describe_event(0x80000001, b"short"))

    def test_malformed_logs_raise_error(self):
        ev = report_evidence("gcp-snp-20261009-analyst-verify.md")
        log = base64.b64decode(ev["tpm"]["event_log_b64"])
        self.assertTrue(sb.parse_event_log(log))
        for bad in (log[:-7], log[:40], b"", log[:200] + b"\xff" * 10):
            with self.assertRaises(sb.Error):
                sb.parse_event_log(bad)

    def test_sha384_bank(self):
        ev = report_evidence("gcp-tdx-20261009-analyst-verify.md")
        log = base64.b64decode(ev["tpm"]["event_log_b64"])
        sha256, sha384 = sb.parse_event_log(log), sb.parse_event_log(log, sb.ALG_SHA384)
        self.assertEqual([e[:2] + e[3:] for e in sha256], [e[:2] + e[3:] for e in sha384])
        self.assertTrue(all(len(e[2]) == 48 for e in sha384 if e[1] != 3))
        with self.assertRaises(sb.Error) as cm:
            sb.parse_event_log(log, 0x0004)
        self.assertIn("no digest algorithm 0x4", str(cm.exception))
        # A log with the SHA-256 bank only.
        spec = b"Spec ID Event03\0" + struct.pack("<IBBBBI", 0, 0, 2, 0, 2, 1) + struct.pack("<HH", 0xB, 32) + b"\0"
        one = struct.pack("<II", 0, 3) + bytes(20) + struct.pack("<I", len(spec)) + spec + \
            struct.pack("<IIIH", 7, 4, 1, 0xB) + bytes(32) + struct.pack("<I", 4) + bytes(4)
        self.assertEqual(len(sb.parse_event_log(one)), 1)
        with self.assertRaises(sb.Error) as cm:
            sb.parse_event_log(one, sb.ALG_SHA384)
        self.assertIn("an event without a SHA-384 digest", str(cm.exception))


class Disk(unittest.TestCase):
    def test_gpt(self):
        types = [sb.GPT_ESP, sb.GPT_ROOT_X86_64, sb.GPT_ROOT_X86_64_VERITY]
        entries = bytearray(128 * 128)
        for i, t in enumerate(types):
            struct.pack_into("<16s16sQQ", entries, 128 * i, t.bytes_le, uuid.uuid4().bytes_le, 2048 * (i + 1), 2048 * (i + 1) + 7)
        header = bytearray(512)
        header[:8] = b"EFI PART"
        struct.pack_into("<QII", header, 72, 2, 128, 128)
        with tempfile.NamedTemporaryFile() as f:
            f.write(bytes(512) + bytes(header) + bytes(entries))
            f.flush()
            self.assertEqual(sb.check_disk(f.name), 2048 * 512)
            event = sb.gpt_event(f.name)
            self.assertEqual(len(event), 92 + 8 + 3 * 128)
            self.assertEqual(event[:92], bytes(header[:92]))
            f.seek(1024 + 128 * 2)
            f.write(bytes(16))
            f.flush()
            with self.assertRaises(sb.Error):
                sb.check_disk(f.name)


if __name__ == "__main__":
    unittest.main()
