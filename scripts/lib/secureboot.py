#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Secure Boot inputs of the appliance image, and the PCRs and TD registers they give on GCE.

The firmware boots one unsigned PE file, the UKI, with Secure Boot enforced.
Instead of a certificate, the Secure Boot db holds the UKI's Authenticode
SHA-256, so the firmware starts this UKI and nothing else. The PK and KEK
certificates carry public keys derived from a fixed string, so nobody has
their private keys and nobody can sign an update of db or dbx. The build
needs no key, and everything here can be recomputed from the repository and
the build output.

  secureboot.py check-dependencies
      check that the pinned PE parsing dependency is installed
  secureboot.py authenticode PE
      print the Authenticode SHA-256 of an unsigned PE file (the UKI)
  secureboot.py roothash UKI [--roothash-file FILE]
      print the dm-verity root hash on the UKI's command line (its .cmdline
      section), the release ID: one roothash= value of 64 lowercase hex
      digits, read the way attestd reads its command line at boot, but
      stricter (see uki_roothash). FILE, a .roothash file mkosi wrote, must
      hold the same hash
  secureboot.py db HASH OUT
      write the db file GCE takes for that hash: an authenticated variable
      holding one EFI_SIGNATURE_LIST with one EFI_CERT_SHA256 entry
  secureboot.py artifacts UKI
      print, as JSON, the release.json artifacts of the Secure Boot setup:
      uki-authenticode and the SHA-256 of what is enrolled as db (the
      signature list), PK, KEK and dbx (its signature lists)
  secureboot.py certs DIR [--check]
      write PK.der and KEK.der to DIR, or check that DIR holds exactly them
  secureboot.py lists FILE OUT
      write the signature lists inside an authenticated variable file (a db
      file, or a uefi.org dbx update such as dbx.bin)
  secureboot.py check-disk RAW
      check the disk's GPT (an ESP, the root and its verity hash, nothing
      else) and print the ESP's byte offset
  secureboot.py predict --platform gcp-snp|gcp-tdx --uki UKI [--disk RAW]
                        [--dir DIR] [--release release.json]
      print, as JSON, the PCRs this image gives on GCE that the build
      determines: 7 (the Secure Boot databases) on both platforms, 4 (the
      UKI) on gcp-snp, 2 (the GPT and the UKI) on gcp-tdx (needs --disk),
      and 12 and 13, which stay zero because the ESP holds nothing that
      systemd-stub measures there (credentials, add-ons, extensions). DIR holds PK.der, KEK.der and dbx.bin
      (default: the committed platforms/gcp-snp/appliance/secureboot). With
      --release, the manifest's Secure Boot artifacts must be the ones
      `artifacts` gives for this UKI and DIR.
  secureboot.py check-image IMAGE_JSON DB
      check that a GCE image (`gcloud compute images describe --format=json`)
      enrolls exactly the committed PK, KEK and dbx and the db file DB
  secureboot.py events EVIDENCE [PCR...]
      list the events of the vTPM event log in a saved evidence file
      (`vopenshell verify --save-evidence`), replay it, and compare the
      result with the quoted PCRs
  secureboot.py rtmr --uki UKI --disk RAW [--dir DIR] [--release release.json]
      print, as JSON, what the build determines of the TD's registers on
      gcp-tdx: RTMR1 (the GPT and the UKI), RTMR2 (the UKI's sections as
      systemd-stub 257 measures them), the UKI's Authenticode SHA-384, and
      the release's events in RTMR0: the SHA-384 digests of the Secure Boot
      configuration (SecureBoot, PK, KEK, db, dbx) and of the db entry that
      admits the UKI. DIR and --release as for predict
  secureboot.py firmware FD --expect-sha384 HEX
      check that the TDX firmware FD (Google's TDVF binary, named by its
      SHA-384) has the SHA-384 HEX, then print, as JSON, that SHA-384, the
      MRTD the TDX module computes when the host loads the firmware, the
      SHA-384 of its configuration firmware volume (the CFV event of RTMR0)
      and the sections of its TDX metadata
  secureboot.py ccel EVIDENCE|CCEL [--quote QUOTE] [--release release.json]
                     [--host-entry LABEL]
      list the events of a TD's CC event log (CCEL): tdx.ccel_b64 of a saved
      evidence file, or the log area /sys/firmware/acpi/tables/data/CCEL
      with the raw TD quote in QUOTE; replay it, compare the result with the
      quoted RTMRs, and name the RTMR0 events by the slots of the RTMR0
      template; exit 1 if the replay differs, RTMR0 does not follow the
      template, or (with --release) the release's slots (CFV, Secure Boot,
      db authority) are not the manifest's tdx.rtmr0 values. With
      --host-entry, which needs --release, print instead, as JSON, an rtmr0
      host entry called LABEL for review: the host's slots (TD HOB, ACPI
      tables, boot variables) and the quote's TD attributes and XFAM;
      nothing, and exit 1, in those cases. The quote is not verified here;
      the verifier does that

The Authenticode hash follows the PE/COFF specification ("Calculating the PE
Image Hash") the way EDK2's DxeImageVerificationLib (HashPeImage) computes it
when it looks for an EFI_CERT_SHA256 entry in db for an unsigned image: the
headers without the CheckSum field and the Certificate Table directory
entry, then the sections in file order. The UKI must have no certificate
table and no data after its last section, so that no reading of the
specification can give another value. The firmware's measurement of the UKI
into RTMR1 is the same hash computed with SHA-384.

GCE takes a database file of type BIN (a name ending in .bin) as an
authenticated variable, the format of uefi.org's dbx updates, and enrolls
the signature lists inside it without checking the signature; with a bare
list GCE stops the VM about 50 s after creation, before the firmware prints
anything (both seen on N2D SEV-SNP and C3 TDX on 2026-10-10). An X.509 file
is enrolled as a one-entry list.

The PCR model is GCE's firmware as observed in the event logs of the
hardware runs (tests/fixtures/reports/ and the keyless runs of 2026-10-10):
PCR 7 measures SecureBoot, PK, KEK, db and dbx (GCE wraps an X.509 PK or KEK
in a signature list owned by GCE_X509_OWNER), a separator, then the db entry
that admitted the UKI (EV_EFI_VARIABLE_AUTHORITY). On
gcp-snp the UKI's EV_EFI_BOOT_SERVICES_APPLICATION event goes to PCR 4 after
the "Calling EFI Application from Boot Option" action and a separator; on
gcp-tdx it goes to PCR 2 after a separator and the GPT event.

On gcp-tdx the firmware and systemd-stub also extend the TD's registers,
with SHA-384, and record the events in the CCEL (MR index 1 to 4 for RTMR0
to RTMR3). The model, from the same hardware runs and the CCELs of probe
VMs of 2026-10-14 (C3, Google's firmware 53c558fe..., Secure Boot on and
off):
  RTMR1  the "Calling EFI Application from Boot Option" action, one
         separator, the GPT, the UKI's Authenticode SHA-384, then the
         "Exit Boot Services Invocation" and "Exit Boot Services Returned
         with Success" actions (one PD boot disk, Secure Boot on: with it
         off the firmware also measures the kernel inside the UKI)
  RTMR2  systemd-stub 257's events of the UKI's sections, the ones it also
         measures into PCR 11: per section, in the stub's order, the name
         with its NUL, then the contents (with a vTPM attached; without one
         the Linux EFI stub adds its initrd and command line events)
  RTMR3  nothing (Linux 6.12 cannot extend it)
  RTMR0  a template: the TD HOB, the CFV, SecureBoot, PK, KEK, db and dbx,
         one separator, three "ACPI DATA" events, the boot variables
         (BootOrder, Boot0001, Boot0000), then the db entry that admitted
         the UKI. The build determines the Secure Boot events, Google's
         firmware binary the CFV; the TD HOB, the ACPI tables and the boot
         variables are the host's, recorded per machine type in
         platforms/gcp-tdx/rtmr0-hosts.json
  MRTD   the pages the host adds for the sections of the firmware's TDX
         metadata and the contents of its boot firmware volume, as the TDX
         module measures them (computed from Google's binary; see
         platforms/gcp-tdx/firmware.json)

PE parsing and Authenticode hashing use the pinned LIEF build dependency.
Other commands use only the standard library.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import struct
import sys
import uuid

EFI_GLOBAL_VARIABLE = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")
EFI_IMAGE_SECURITY_DATABASE = uuid.UUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f")
EFI_CERT_SHA256 = uuid.UUID("c1c41626-504c-4092-aca9-41f936934328")
EFI_CERT_X509 = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072")
EFI_CERT_TYPE_PKCS7 = uuid.UUID("4aafd29d-68df-49ee-8aa9-347d375665a7")
# SignatureOwner of the db entry: a fixed vopenshell GUID. It is part of the
# db variable and of the authority event, so of PCR 7.
VOPENSHELL_OWNER = uuid.UUID("5b8e8c5e-2f6c-4e0b-9a3b-7a1d0c9e4f21")
# The SignatureOwner GCE gives an X.509 PK, KEK or db it wraps in a signature
# list (seen in every GCE event log so far).
GCE_X509_OWNER = uuid.UUID("d281fad2-8d88-47a4-9792-5baa47bb1b89")

GPT_ESP = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
GPT_ROOT_X86_64 = uuid.UUID("4f68bce3-e8cd-4db1-96e7-fbcaf984b709")
GPT_ROOT_X86_64_VERITY = uuid.UUID("2c7357ed-ebd2-46d9-aec1-23d437ec2bf5")

SECUREBOOT_DIR = os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "platforms", "gcp-snp", "appliance", "secureboot"))

# The PK and KEK: label of the derived public key, common name, serial number.
CERTS = (
    ("PK.der", b"vopenshell secure boot PK", "vopenshell Secure Boot PK (no private key)", 1),
    ("KEK.der", b"vopenshell secure boot KEK", "vopenshell Secure Boot KEK (no private key)", 2),
)


class Error(ValueError):
    pass


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def _u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


# --- Authenticode -------------------------------------------------------------------------------

AUTHENTICODE_HASHES = ("sha256", "sha384")


def authenticode_sha256(data, unsigned=True):
    """Authenticode SHA-256 of the PE image `data` (bytes): the db entry and
    the vTPM's measurement of the UKI."""
    return authenticode(data, "sha256", unsigned)


def authenticode_sha384(data, unsigned=True):
    """Authenticode SHA-384 of the PE image `data` (bytes): the TDX
    firmware's measurement of the UKI into RTMR1."""
    return authenticode(data, "sha384", unsigned)


def _lief():
    """Load exactly the build dependency used to validate measurement hashes."""
    try:
        import lief
        from importlib.metadata import version
        installed = version("lief")
    except ImportError as e:
        raise Error("LIEF is required for PE commands; install scripts/requirements.txt") from e
    if installed != "1.0.0":
        raise Error("LIEF 1.0.0 is required (installed %s); install scripts/requirements.txt" % installed)
    # Malformed inputs are reported through Error, with our CLI's own
    # diagnostics. Do not let permissive parser logs print untrusted names.
    lief.logging.disable()
    return lief


def _parse_pe(data):
    """Parse the supported PE profile with LIEF, refusing truncated headers.

    LIEF intentionally accepts partial files. Check the complete on-disk
    headers and section count before trusting its parsed representation.
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise Error("not a PE file (no MZ header)")
    pe = _u32(data, 0x3C)
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        raise Error("no PE signature at e_lfanew")
    opt = pe + 24
    opt_size = _u16(data, pe + 20)
    if opt_size < 2 or opt + opt_size > len(data):
        raise Error("optional header out of range")
    magic = _u16(data, opt)
    directory_offset = {0x10B: 96, 0x20B: 112}.get(magic)
    if directory_offset is None:
        raise Error("unknown optional header magic %#x" % magic)
    n_sections = _u16(data, pe + 6)
    if opt + opt_size + 40 * n_sections > len(data):
        raise Error("section table out of range")
    lief = _lief()
    config = lief.PE.ParserConfig()
    for field in ("parse_signature", "parse_exports", "parse_imports", "parse_rsrc", "parse_reloc",
                  "parse_exceptions", "parse_arm64x_binary"):
        setattr(config, field, False)
    binary = lief.PE.parse(bytes(data), config)
    if binary is None or len(binary.sections) != n_sections:
        raise Error("LIEF could not parse every PE section")
    return binary


def authenticode(data, alg, unsigned=True):
    """LIEF's Authenticode SHA-256/SHA-384 of the supported PE profile.

    Unsigned UKIs must contain only complete headers and nonoverlapping
    sections, with no certificate table or trailing data. This keeps the
    build's interpretation unambiguous across firmware implementations.
    """
    if alg not in AUTHENTICODE_HASHES:
        raise Error("no Authenticode hash %r here (only %s)" % (alg, ", ".join(AUTHENTICODE_HASHES)))
    binary = _parse_pe(data)
    # LIEF's hash and the previous firmware model agree for the standard
    # 16-directory UKI profile. Refuse alternate layouts rather than
    # silently predicting a different firmware hash.
    directory_offset = 96 if binary.optional_header.magic.name == "PE32" else 112
    if (binary.header.sizeof_optional_header < directory_offset + 16 * 8
            or binary.optional_header.numberof_rva_and_size != 16):
        raise Error("the PE file must have exactly 16 complete data directories")
    headers = binary.optional_header.sizeof_headers
    table_end = (binary.dos_header.addressof_new_exeheader + 24
                 + binary.header.sizeof_optional_header + 40 * binary.header.numberof_sections)
    if headers > len(data) or table_end > headers:
        raise Error("headers out of range")
    end = headers
    total = headers
    for section in sorted(binary.sections, key=lambda s: s.pointerto_raw_data):
        size, start = section.sizeof_raw_data, section.pointerto_raw_data
        if not size:
            continue
        if start < end or start + size > len(data):
            raise Error("section data out of range or overlapping")
        end = start + size
        total += size
    cert = binary.data_directories[4]
    if cert.size:
        if unsigned:
            raise Error("the PE file is signed (it has a certificate table)")
        if cert.rva < end or cert.rva + cert.size != len(data):
            raise Error("the attribute certificate table is not at the end of the file")
    if unsigned and total != len(data):
        raise Error("the PE file has %d bytes outside its headers and sections" % (len(data) - total))
    lief = _lief()
    algorithm = lief.PE.ALGORITHMS.SHA_256 if alg == "sha256" else lief.PE.ALGORITHMS.SHA_384
    return bytes(binary.authentihash(algorithm))


# --- the UKI's command line ---------------------------------------------------------------------

# The most bytes uki_roothash reads from a .cmdline section (the build's
# have about 330).
MAX_CMDLINE = 4096


def section_headers(data):
    """[(name (8 bytes), VirtualSize, SizeOfRawData, PointerToRawData)] of
    the sections of the PE file `data`, in table order."""
    # Keep the binary alive while accessing LIEF's borrowed section views.
    binary = _parse_pe(data)
    return [(s.fullname, s.virtual_size, s.sizeof_raw_data, s.pointerto_raw_data)
            for s in binary.sections]


def pe_section(data, name, limit):
    """The contents of the one section called `name` (at most 8 characters)
    in the PE file `data`: min(VirtualSize, SizeOfRawData) bytes, or
    SizeOfRawData if VirtualSize is 0: the bytes GNU objcopy's --only-section
    copies from an image (without the file alignment's padding). A missing
    or repeated section, one of more than `limit` bytes and one that ends
    past the end of `data` are refused.

    Both this reader and Authenticode hashing use the same LIEF parser;
    these section-size and uniqueness checks remain application policy."""
    want = name.encode("ascii").ljust(8, b"\0")
    found = [s for s in section_headers(data) if s[0] == want]
    if len(found) != 1:
        raise Error("%d %s sections, expected 1" % (len(found), name))
    _, virtual_size, raw_size, raw_ptr = found[0]
    size = min(virtual_size, raw_size) if virtual_size else raw_size
    if size > limit:
        raise Error("the %s section has %d bytes, more than %d" % (name, size, limit))
    if raw_ptr + size > len(data):
        raise Error("the %s section ends past the end of the file" % name)
    return data[raw_ptr:raw_ptr + size]


def uki_roothash(data):
    """The dm-verity root hash on the kernel command line that the UKI `data`
    carries (its .cmdline section): the release ID.

    It follows attestd's release_id_from_cmdline
    (crates/attestd/src/platform/mod.rs), which reads the release ID from
    the booted kernel's command line: only tokens that start with roothash=
    count, and their values must not conflict. It is stricter, so that
    attestd's function returns the same value for every command line this
    one accepts: the bytes must be printable ASCII (after the trailing NULs
    are removed), so a space is the only separator, and every value must be
    64 lowercase hex digits, the form of a release ID. Quotes are refused
    as well: systemd, whose veritysetup generator reads roothash= at boot,
    does not split the command line inside single or double quotes, so it
    could see other tokens than attestd and this reader. A command line
    without roothash= is refused (attestd would then try usrhash=)."""
    cmdline = pe_section(data, ".cmdline", MAX_CMDLINE).rstrip(b"\0")
    for i, c in enumerate(cmdline):
        if not 0x20 <= c <= 0x7E:
            raise Error("the .cmdline section has the byte %#04x at offset %d, not printable ASCII" % (c, i))
        if c in b"\"'":
            raise Error("the .cmdline section has a quote (%#04x) at offset %d: systemd does not split the command "
                        "line inside quotes, attestd does" % (c, i))
    text = cmdline.decode("ascii")
    values = [t[len("roothash="):] for t in text.split(" ") if t.startswith("roothash=")]
    if not values:
        raise Error("no roothash= on the UKI command line %r" % text)
    for v in values:
        if len(v) != 64 or any(c not in "0123456789abcdef" for c in v):
            raise Error("roothash=%s on the UKI command line is not 64 lowercase hex digits" % v)
    if len(set(values)) != 1:
        raise Error("conflicting roothash= values on the UKI command line: %s" % ", ".join(sorted(set(values))))
    return values[0]


def roothash(uki, roothash_file=None):
    """uki_roothash of the file `uki`. A .roothash file that mkosi wrote
    next to it (the pinned mkosi writes none) must hold the same hash, but
    only the measured command line gives the value."""
    value = uki_roothash(_read(uki))
    if roothash_file is not None and b"".join(_read(roothash_file).split()) != value.encode():
        raise Error("%s does not hold the root hash on the UKI's command line (%s)" % (roothash_file, value))
    return value


# --- signature lists ----------------------------------------------------------------------------

def esl_sha256(digest, owner=VOPENSHELL_OWNER):
    """An EFI_SIGNATURE_LIST with one EFI_CERT_SHA256 entry."""
    if len(digest) != 32:
        raise Error("a SHA-256 digest has 32 bytes")
    return EFI_CERT_SHA256.bytes_le + struct.pack("<III", 28 + 48, 0, 48) + owner.bytes_le + digest


def esl_x509(der, owner=GCE_X509_OWNER):
    """An EFI_SIGNATURE_LIST with one EFI_CERT_X509 entry."""
    return EFI_CERT_X509.bytes_le + struct.pack("<III", 28 + 16 + len(der), 0, 16 + len(der)) + owner.bytes_le + der


def check_esl(data):
    """The (type, owner, data) entries of a sequence of signature lists."""
    out = []
    off = 0
    while off < len(data):
        if off + 28 > len(data):
            raise Error("truncated signature list at byte %d" % off)
        sig_type = uuid.UUID(bytes_le=data[off:off + 16])
        list_size, header_size, sig_size = struct.unpack_from("<III", data, off + 16)
        if list_size < 28 or off + list_size > len(data) or sig_size < 16 or \
                (list_size - 28 - header_size) % sig_size:
            raise Error("malformed signature list at byte %d" % off)
        p = off + 28 + header_size
        while p < off + list_size:
            out.append((sig_type, uuid.UUID(bytes_le=data[p:p + 16]), data[p + 16:p + sig_size]))
            p += sig_size
        off += list_size
    return out


def variable_lists(update):
    """The signature lists inside an authenticated variable (EFI_TIME, a
    WIN_CERTIFICATE_UEFI_GUID, then the lists), such as a uefi.org dbx
    update or a db file from auth_variable."""
    if len(update) < 16 + 24:
        raise Error("too short for an EFI_VARIABLE_AUTHENTICATION_2")
    length, revision, cert_type = struct.unpack_from("<IHH", update, 16)
    if revision != 0x0200 or cert_type != 0x0EF1 or uuid.UUID(bytes_le=update[24:40]) != EFI_CERT_TYPE_PKCS7:
        raise Error("not an EFI_VARIABLE_AUTHENTICATION_2 with a PKCS#7 certificate")
    lists = update[16 + length:]
    check_esl(lists)
    return lists


# --- PK and KEK: certificates without a private key ---------------------------------------------

# NIST P-256
P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B


def nums_point(label):
    """A P-256 point whose discrete logarithm nobody knows: x is the first
    SHA-256(label || " " || counter) that is the x-coordinate of a curve
    point, y the even square root."""
    for counter in range(256):
        x = int.from_bytes(hashlib.sha256(label + b" %d" % counter).digest(), "big")
        if x >= P256_P:
            continue
        rhs = (pow(x, 3, P256_P) - 3 * x + P256_B) % P256_P
        y = pow(rhs, (P256_P + 1) // 4, P256_P)
        if y * y % P256_P != rhs:
            continue
        if y & 1:
            y = P256_P - y
        return x, y
    raise Error("no curve point for %r" % label)


def _der(tag, body):
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(nb)]) + nb + body


def _seq(*items):
    return _der(0x30, b"".join(items))


def _int(v):
    return _der(0x02, v.to_bytes(v.bit_length() // 8 + 1, "big"))


def _oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(chunk))
    return _der(0x06, bytes(body))


ECDSA_WITH_SHA256 = _seq(_oid("1.2.840.10045.4.3.2"))
SHA256_ALGORITHM = _seq(_oid("2.16.840.1.101.3.4.2.1"), b"\x05\x00")


def nums_certificate(label, common_name, serial):
    """An X.509 certificate (DER) for the P-256 key nums_point(label).

    No private key exists, so the certificate cannot carry a valid
    self-signature: it holds the smallest well-formed ECDSA value (r = s = 1).
    Firmware never checks a PK's or KEK's own signature; it uses their keys
    only to verify signed updates of the variables, which nobody can sign."""
    x, y = nums_point(label)
    spki = _seq(_seq(_oid("1.2.840.10045.2.1"), _oid("1.2.840.10045.3.1.7")),
                _der(0x03, b"\x00\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")))
    name = _seq(_der(0x31, _seq(_oid("2.5.4.3"), _der(0x0C, common_name.encode()))))
    validity = _seq(_der(0x17, b"260101000000Z"), _der(0x18, b"99991231235959Z"))
    tbs = _seq(_der(0xA0, _int(2)), _int(serial), ECDSA_WITH_SHA256, name, validity, name, spki)
    return _seq(tbs, ECDSA_WITH_SHA256, _der(0x03, b"\x00" + _seq(_int(1), _int(1))))


def certificates():
    return {name: nums_certificate(label, cn, serial) for name, label, cn, serial in CERTS}


# The EFI_TIME of the authentication header. Only an update of an existing
# time-based authenticated variable compares it; the initial state has none.
AUTH_TIME = (2026, 1, 1)


def auth_variable(esl, kek_der):
    """The signature lists `esl` as GCE takes a database file of type BIN: an
    authenticated variable (EFI_VARIABLE_AUTHENTICATION_2, as in uefi.org's
    dbx update files): a fixed EFI_TIME, a WIN_CERTIFICATE_UEFI_GUID holding
    a PKCS#7 SignedData, then the lists. GCE enrolls the lists and does not
    verify the signature (seen on N2D SEV-SNP and C3 TDX on 2026-10-10; with
    a bare list GCE stops the VM before the firmware prints anything). Nobody can sign with
    the KEK, so the SignedData names it as the signer with the dummy ECDSA
    value r = s = 1, like its certificate; the file is deterministic."""
    name = _seq(_der(0x31, _seq(_oid("2.5.4.3"), _der(0x0C, CERTS[1][2].encode()))))
    signer_info = _seq(_int(1), _seq(name, _int(CERTS[1][3])), SHA256_ALGORITHM, ECDSA_WITH_SHA256,
                       _der(0x04, _seq(_int(1), _int(1))))
    signed_data = _seq(_int(1), _der(0x31, SHA256_ALGORITHM), _seq(_oid("1.2.840.113549.1.7.1")),
                       _der(0xA0, kek_der), _der(0x31, signer_info))
    win_certificate = struct.pack("<IHH", 24 + len(signed_data), 0x0200, 0x0EF1) + EFI_CERT_TYPE_PKCS7.bytes_le
    efi_time = struct.pack("<HBBBBBBIhBB", AUTH_TIME[0], AUTH_TIME[1], AUTH_TIME[2], 0, 0, 0, 0, 0, 0, 0, 0)
    return efi_time + win_certificate + signed_data + esl


# --- GPT ----------------------------------------------------------------------------------------

def read_gpt(path, sector=512):
    """(primary header (92 bytes), [(type GUID, first LBA, last LBA, entry bytes)])
    of the partitions in use, in table order."""
    with open(path, "rb") as f:
        f.seek(sector)
        header = f.read(sector)
        if header[:8] != b"EFI PART":
            raise Error("%s: no GPT header at LBA 1" % path)
        entries_lba, n_entries, entry_size = _u64(header, 72), _u32(header, 80), _u32(header, 84)
        if entry_size < 128 or n_entries > 1024:
            raise Error("%s: unexpected GPT entry array" % path)
        f.seek(entries_lba * sector)
        table = f.read(n_entries * entry_size)
    parts = []
    for i in range(n_entries):
        e = table[i * entry_size:(i + 1) * entry_size]
        type_guid = uuid.UUID(bytes_le=e[:16])
        if type_guid.int:
            parts.append((type_guid, _u64(e, 32), _u64(e, 40), e))
    return header[:92], parts


def gpt_event(path):
    """The UEFI_GPT_DATA the firmware measures as EV_EFI_GPT_EVENT: the
    92-byte primary header, the number of partitions in use (UINTN) and
    their entries."""
    header, parts = read_gpt(path)
    return header + struct.pack("<Q", len(parts)) + b"".join(p[3] for p in parts)


def check_disk(path):
    """The ESP's byte offset, after checking the partitions: ESP, root and
    root verity hash, nothing else (no verity signature partition)."""
    _, parts = read_gpt(path)
    types = [p[0] for p in parts]
    if types != [GPT_ESP, GPT_ROOT_X86_64, GPT_ROOT_X86_64_VERITY]:
        raise Error("%s: partitions %s, expected esp, root-x86-64 and root-x86-64-verity"
                    % (path, ", ".join(str(t) for t in types)))
    return parts[0][1] * 512


# --- PCRs ---------------------------------------------------------------------------------------

SEPARATOR = b"\0\0\0\0"
CALLING_EFI_APPLICATION = b"Calling EFI Application from Boot Option"


def _extend(pcr, digest):
    return hashlib.sha256(pcr + digest).digest()


def _replay(*digests):
    pcr = bytes(32)
    for d in digests:
        pcr = _extend(pcr, d)
    return pcr


def _sha(b):
    return hashlib.sha256(b).digest()


# The TD's registers (MRTD, RTMRs) are SHA-384.

def _sha384(b):
    return hashlib.sha384(b).digest()


def _extend384(mr, digest):
    return hashlib.sha384(mr + digest).digest()


def _replay384(*digests):
    mr = bytes(48)
    for d in digests:
        mr = _extend384(mr, d)
    return mr


def variable_event(guid, name, data):
    """UEFI_VARIABLE_DATA: VariableName GUID, name length (characters), data
    length, the name in UTF-16 without terminator, the data."""
    return guid.bytes_le + struct.pack("<QQ", len(name), len(data)) + name.encode("utf-16-le") + data


def secure_boot_events(pk_der, kek_der, db, dbx):
    """The events of the Secure Boot configuration GCE's firmware measures
    (EV_EFI_VARIABLE_DRIVER_CONFIG; PCR 7, and RTMR0 on gcp-tdx): SecureBoot
    = 1, PK, KEK (as GCE wraps them), db and dbx."""
    return [
        variable_event(EFI_GLOBAL_VARIABLE, "SecureBoot", b"\x01"),
        variable_event(EFI_GLOBAL_VARIABLE, "PK", esl_x509(pk_der)),
        variable_event(EFI_GLOBAL_VARIABLE, "KEK", esl_x509(kek_der)),
        variable_event(EFI_IMAGE_SECURITY_DATABASE, "db", db),
        variable_event(EFI_IMAGE_SECURITY_DATABASE, "dbx", dbx),
    ]


def authority_event(authority):
    """The EV_EFI_VARIABLE_AUTHORITY event of the db entry (owner GUID and
    data) that admitted the boot application."""
    return variable_event(EFI_IMAGE_SECURITY_DATABASE, "db", authority)


def pcr7(pk_der, kek_der, db, dbx, authority):
    """PCR 7 on GCE: the Secure Boot configuration, a separator, then the db
    entry (owner GUID and data) that admitted the boot application."""
    return _replay(*[_sha(e) for e in secure_boot_events(pk_der, kek_der, db, dbx)],
                   _sha(SEPARATOR), _sha(authority_event(authority)))


def pcr4_snp(application):
    return _replay(_sha(CALLING_EFI_APPLICATION), _sha(SEPARATOR), application)


def pcr2_tdx(gpt, application):
    return _replay(_sha(SEPARATOR), _sha(gpt), application)


# --- RTMRs (gcp-tdx) ----------------------------------------------------------------------------

EXIT_BOOT_SERVICES_INVOCATION = b"Exit Boot Services Invocation"
EXIT_BOOT_SERVICES_SUCCESS = b"Exit Boot Services Returned with Success"


def rtmr1_tdx(gpt, application):
    """RTMR1 on gcp-tdx: the boot of the UKI from Boot0001 with one
    separator, the GPT (UEFI_GPT_DATA), the UKI's Authenticode SHA-384
    `application`, and a successful ExitBootServices. The firmware hashes
    the action strings without a NUL."""
    return _replay384(_sha384(CALLING_EFI_APPLICATION), _sha384(SEPARATOR), _sha384(gpt), application,
                      _sha384(EXIT_BOOT_SERVICES_INVOCATION), _sha384(EXIT_BOOT_SERVICES_SUCCESS))


# The UKI sections systemd-stub 257 measures, in its order
# (src/fundamental/uki.h, unified_sections[]); it never measures .pcrsig.
# For each one present it logs an EV_IPL event of the name with its NUL, then
# one of the contents: VirtualSize bytes of the loaded image. The events go
# to PCR 11 and, through the EFI CC measurement protocol, to RTMR2.
STUB_SECTIONS = (".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash", ".dtb", ".uname", ".sbat",
                 ".pcrpkey", ".profile", ".dtbauto", ".hwids")
# The stub this model was checked with (CC measurement exists since 256; 261
# also measures add-ons there). Its .sdmagic section names it.
STUB_MAGIC = re.compile(rb"#### LoaderInfo: systemd-stub 257\.[0-9A-Za-z.~+-]+ ####")


def stub_sections(data):
    """[(name, contents)] of the sections of the UKI `data` that
    systemd-stub measures, in the order it measures them.

    A UKI this model does not cover is refused: a stub other than
    systemd-stub 257; a .profile section (a multi-profile UKI: the stub
    measures the selected profile into the TPM only); a measured section
    that appears twice, has VirtualSize 0 (the stub skips it) or a
    VirtualSize larger than its SizeOfRawData (the loader pads it with
    zeros)."""
    headers = section_headers(data)
    magic = [s for s in headers if s[0] == b".sdmagic"]
    if len(magic) != 1:
        raise Error("%d .sdmagic sections, expected 1 (the stub's version)" % len(magic))
    contents = pe_section(data, ".sdmagic", 256).rstrip(b"\0")
    if not STUB_MAGIC.fullmatch(contents):
        raise Error("the UKI's stub is %s, not systemd-stub 257, whose measurements this model follows"
                    % _printable(contents.decode("latin-1")))
    names = []
    for raw_name, _, _, _ in headers:
        name, _, rest = raw_name.partition(b"\0")
        if rest.strip(b"\0"):
            raise Error("a section name %s with bytes after its NUL" % _printable(raw_name.decode("latin-1")))
        names.append(name)
    if b".profile" in names:
        raise Error("the UKI has a .profile section: systemd-stub measures the selected profile only into the "
                    "TPM, so RTMR2 would not show it; multi-profile UKIs are not supported")
    out = []
    for name in STUB_SECTIONS:
        found = [h for n, h in zip(names, headers) if n == name.encode()]
        if not found:
            continue
        if len(found) != 1:
            raise Error("%d %s sections, expected at most 1" % (len(found), name))
        _, virtual_size, raw_size, raw_ptr = found[0]
        if virtual_size == 0:
            raise Error("the %s section has VirtualSize 0 (systemd-stub would not measure it)" % name)
        if virtual_size > raw_size:
            raise Error("the %s section has VirtualSize %d, more than its SizeOfRawData %d: the loader pads it "
                        "with zeros, which this model does not cover" % (name, virtual_size, raw_size))
        if raw_ptr + virtual_size > len(data):
            raise Error("the %s section ends past the end of the file" % name)
        out.append((name, data[raw_ptr:raw_ptr + virtual_size]))
    return out


def stub_events(sections):
    """The SHA-384 digests systemd-stub extends for `sections` ([(name,
    contents)]): the name with its NUL, then the contents, per section."""
    out = []
    for name, contents in sections:
        out += [_sha384(name.encode("ascii") + b"\0"), _sha384(contents)]
    return out


def rtmr2_tdx(uki):
    """RTMR2 on gcp-tdx: systemd-stub's events of the UKI's sections and
    nothing else (no credentials, add-ons or extensions on the ESP; the
    Linux EFI stub measures into the vTPM only)."""
    return _replay384(*stub_events(stub_sections(uki)))


def rtmr0_release(pk_der, kek_der, db, dbx, authority):
    """The release's events in RTMR0 on gcp-tdx: the SHA-384 digests of the
    events PCR 7 has, the Secure Boot configuration ("secure_boot":
    SecureBoot, PK, KEK, db, dbx) and the db entry that admitted the UKI
    ("db_authority")."""
    return {
        "secure_boot": [_sha384(e) for e in secure_boot_events(pk_der, kek_der, db, dbx)],
        "db_authority": _sha384(authority_event(authority)),
    }


def rtmr0_events(td_hob, cfv, release, acpi, boot_variables):
    """The digests of the RTMR0 template, in order: the TD HOB
    (EV_EFI_HANDOFF_TABLES2), the CFV (EV_EFI_PLATFORM_FIRMWARE_BLOB2), the
    five Secure Boot events, one separator, the three "ACPI DATA" events
    (EV_PLATFORM_CONFIG_FLAGS), the boot variables (EV_EFI_VARIABLE_BOOT,
    digests of the variables' data), and the db authority."""
    if len(release["secure_boot"]) != 5 or len(acpi) != 3 or not boot_variables:
        raise Error("the RTMR0 template has 5 Secure Boot events, 3 ACPI tables and at least 1 boot variable")
    return ([td_hob, cfv] + list(release["secure_boot"]) + [_sha384(SEPARATOR)] + list(acpi)
            + list(boot_variables) + [release["db_authority"]])


def rtmr0_tdx(td_hob, cfv, release, acpi, boot_variables):
    return _replay384(*rtmr0_events(td_hob, cfv, release, acpi, boot_variables))


def _read(path):
    with open(path, "rb") as f:
        return f.read()


def check_image(image, db, sb_dir=SECUREBOOT_DIR):
    """Check a GCE image (`gcloud compute images describe --format=json`):
    its shieldedInstanceInitialState must hold exactly the committed PK, KEK
    and dbx and the given db, byte for byte, the certificates as X509 and
    the databases as BIN. The API returns the bytes in URL-safe base64."""
    state = image.get("shieldedInstanceInitialState") or {}
    want = {
        "pk": ("X509", _read(os.path.join(sb_dir, "PK.der"))),
        "keks": ("X509", _read(os.path.join(sb_dir, "KEK.der"))),
        "dbs": ("BIN", db),
        "dbxs": ("BIN", _read(os.path.join(sb_dir, "dbx.bin"))),
    }
    for field, (file_type, content) in want.items():
        got = state.get(field)
        got = [got] if field == "pk" and got else got or []
        if len(got) != 1:
            raise Error("%s: %d entries, expected 1" % (field, len(got)))
        value = got[0].get("content", "")
        try:
            raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        except ValueError:
            raise Error("%s: content is not base64" % field)
        if got[0].get("fileType") != file_type or raw != content:
            raise Error("%s: a %s of %d bytes (SHA-256 %s), expected the %s of %d bytes (SHA-256 %s)" % (
                field, got[0].get("fileType"), len(raw), _sha(raw).hex(), file_type, len(content), _sha(content).hex()))


# --- TDX firmware -------------------------------------------------------------------------------

# OVMF's table of GUIDed entries at the end of the image (QEMU
# hw/i386/pc_sysfw_ovmf.c) and the entry that locates the TDX metadata
# (QEMU hw/i386/tdvf.c; Intel TDX Virtual Firmware Design Guide 344991-004,
# section 11.6). Google's firmware for C3 TDX VMs is such an image.
OVMF_TABLE_FOOTER = uuid.UUID("96b582de-1fb2-45f7-baea-a366c55a082d")
TDX_METADATA_OFFSET = uuid.UUID("e47a6535-984a-4798-865e-4685a7bf8ec2")
TDVF_BFV, TDVF_CFV, TDVF_TD_HOB, TDVF_TEMP_MEM = 0, 1, 2, 3
TDVF_SECTION_TYPES = {TDVF_BFV: "BFV", TDVF_CFV: "CFV", TDVF_TD_HOB: "TD_HOB", TDVF_TEMP_MEM: "TEMP_MEM"}
TDVF_MR_EXTEND = 1
TDX_PAGE = 4096
# Google's images have 2 MiB.
MAX_FIRMWARE = 16 << 20


def tdvf_sections(fw):
    """The section entries of the TDX metadata of the TDVF image `fw`, in
    metadata order, as dicts (type, attributes, data_offset, raw_size,
    address, memory_size). The metadata is found and checked the way QEMU
    loads a TDVF image; types and attributes this model does not know (a
    permanent memory or payload section, PAGE.AUG) are refused."""
    if not TDX_PAGE <= len(fw) <= MAX_FIRMWARE:
        raise Error("a firmware image of %d bytes (expected 4 KiB to 16 MiB)" % len(fw))
    if fw[-48:-32] != OVMF_TABLE_FOOTER.bytes_le:
        raise Error("no OVMF GUIDed table at the end of the image (not an OVMF or TDVF image)")
    table_end = len(fw) - 50
    left = _u16(fw, table_end) - 18
    if left < 0 or left > table_end:
        raise Error("the OVMF GUIDed table has an invalid length")
    found = []
    end = table_end
    while left > 0:
        if left < 18:
            raise Error("a truncated entry in the OVMF GUIDed table")
        guid = uuid.UUID(bytes_le=fw[end - 16:end])
        size = _u16(fw, end - 18)
        if size < 18 or size > left:
            raise Error("an entry of invalid length %d in the OVMF GUIDed table" % size)
        if guid == TDX_METADATA_OFFSET:
            found.append(fw[end - size:end - 18])
        end -= size
        left -= size
    if len(found) != 1 or len(found[0]) != 4:
        raise Error("%d TDX metadata offset entries in the OVMF GUIDed table, expected 1 of 4 bytes" % len(found))
    offset = len(fw) - _u32(found[0], 0)
    if not 0 <= offset <= len(fw) - 16:
        raise Error("the TDX metadata offset points outside the image")
    signature, length, version, n = struct.unpack_from("<4sIII", fw, offset)
    if signature != b"TDVF" or version != 1:
        raise Error("no TDVF metadata (signature TDVF, version 1) at offset %#x" % offset)
    if n < 2 or length != 16 + 32 * n or offset + length > len(fw):
        raise Error("TDVF metadata of %d bytes with %d sections" % (length, n))
    sections = []
    for i in range(n):
        data_offset, raw_size, address, memory_size, kind, attributes = struct.unpack_from(
            "<IIQQII", fw, offset + 16 + 32 * i)
        what = "TDVF section %d" % i
        if kind not in TDVF_SECTION_TYPES:
            raise Error("%s: type %d, not one of %s" % (what, kind, ", ".join(TDVF_SECTION_TYPES.values())))
        if attributes & ~TDVF_MR_EXTEND:
            raise Error("%s: attributes %#x (only MR.EXTEND, bit 0, is modeled)" % (what, attributes))
        if address % TDX_PAGE or memory_size % TDX_PAGE or not memory_size:
            raise Error("%s: memory %#x..+%#x is not whole pages" % (what, address, memory_size))
        if raw_size > memory_size or data_offset + raw_size > len(fw):
            raise Error("%s: %#x bytes at file offset %#x do not fit" % (what, raw_size, data_offset))
        if (kind in (TDVF_BFV, TDVF_CFV)) != (raw_size > 0):
            raise Error("%s: a %s section with %d bytes of data" % (what, TDVF_SECTION_TYPES[kind], raw_size))
        sections.append({"type": TDVF_SECTION_TYPES[kind], "attributes": attributes, "data_offset": data_offset,
                         "raw_size": raw_size, "address": address, "memory_size": memory_size})
    return sections


def _mr_buffer(operation, gpa):
    """The 128 bytes the TDX module hashes into MRTD for TDH.MEM.PAGE.ADD
    and TDH.MR.EXTEND: the operation's name, then the page's or chunk's GPA
    at byte 16."""
    return operation.ljust(16, b"\0") + struct.pack("<Q", gpa) + bytes(104)


def tdvf_mrtd(fw, sections):
    """MRTD of a TD the host builds from the TDVF image `fw`: for each
    section in metadata order and each 4 KiB page of it, TDH.MEM.PAGE.ADD,
    and for the pages of an MR.EXTEND section (the BFV) TDH.MR.EXTEND of
    each 256-byte chunk, which hashes the chunk as well (as QEMU and KVM
    add them; it gives Google's MRTD)."""
    h = hashlib.sha384()
    for s in sections:
        data = fw[s["data_offset"]:s["data_offset"] + s["raw_size"]].ljust(s["memory_size"], b"\0")
        for page in range(0, s["memory_size"], TDX_PAGE):
            h.update(_mr_buffer(b"MEM.PAGE.ADD", s["address"] + page))
            if s["attributes"] & TDVF_MR_EXTEND:
                for chunk in range(page, page + TDX_PAGE, 256):
                    h.update(_mr_buffer(b"MR.EXTEND", s["address"] + chunk))
                    h.update(data[chunk:chunk + 256])
    return h.digest()


def firmware(fw, expect_sha384):
    """What the TDVF image `fw` (bytes) gives a TD, after checking that its
    SHA-384 (the name Google publishes it under) is `expect_sha384` (hex):
    MRTD, and the SHA-384 of its configuration firmware volume (CFV), which
    the firmware measures into RTMR0 (EV_EFI_PLATFORM_FIRMWARE_BLOB2) after
    the TD HOB."""
    if not re.fullmatch("[0-9a-f]{96}", expect_sha384):
        raise Error("--expect-sha384 %r is not 96 lowercase hex digits" % expect_sha384)
    if len(fw) > MAX_FIRMWARE:
        raise Error("a firmware image of more than %d bytes" % MAX_FIRMWARE)
    got = _sha384(fw).hex()
    if got != expect_sha384:
        raise Error("the firmware's SHA-384 is %s, not %s" % (got, expect_sha384))
    sections = tdvf_sections(fw)
    cfv = [s for s in sections if s["type"] == "CFV"]
    if len(cfv) != 1:
        raise Error("%d CFV sections in the TDX metadata, expected 1" % len(cfv))
    return {
        "sha384": got,
        "mrtd": tdvf_mrtd(fw, sections).hex(),
        "cfv": _sha384(fw[cfv[0]["data_offset"]:cfv[0]["data_offset"] + cfv[0]["raw_size"]]).hex(),
        "sections": sections,
    }


# --- event log ----------------------------------------------------------------------------------

EV_NO_ACTION = 0x3
EV_SEPARATOR = 0x4
EV_PLATFORM_CONFIG_FLAGS = 0xA
EV_EFI_VARIABLE_DRIVER_CONFIG = 0x80000001
EV_EFI_VARIABLE_BOOT = 0x80000002
EV_EFI_PLATFORM_FIRMWARE_BLOB2 = 0x8000000A
EV_EFI_HANDOFF_TABLES2 = 0x8000000B
EV_EFI_VARIABLE_AUTHORITY = 0x800000E0

EVENT_TYPES = {
    0x3: "EV_NO_ACTION", 0x4: "EV_SEPARATOR", 0x5: "EV_ACTION", 0x6: "EV_EVENT_TAG", 0x7: "EV_S_CRTM_CONTENTS",
    0x8: "EV_S_CRTM_VERSION", 0xA: "EV_PLATFORM_CONFIG_FLAGS", 0xB: "EV_TABLE_OF_DEVICES", 0xD: "EV_IPL",
    0x11: "EV_NONHOST_INFO", 0x80000001: "EV_EFI_VARIABLE_DRIVER_CONFIG",
    0x80000002: "EV_EFI_VARIABLE_BOOT", 0x80000003: "EV_EFI_BOOT_SERVICES_APPLICATION",
    0x80000004: "EV_EFI_BOOT_SERVICES_DRIVER", 0x80000006: "EV_EFI_GPT_EVENT", 0x80000007: "EV_EFI_ACTION",
    0x80000008: "EV_EFI_PLATFORM_FIRMWARE_BLOB", 0x8000000A: "EV_EFI_PLATFORM_FIRMWARE_BLOB2",
    0x8000000B: "EV_EFI_HANDOFF_TABLES2", 0x8000000C: "EV_EFI_VARIABLE_BOOT2",
    0x800000E0: "EV_EFI_VARIABLE_AUTHORITY",
}

ALG_SHA256 = 0x000B
ALG_SHA384 = 0x000C
ALG_NAMES = {ALG_SHA256: "SHA-256", ALG_SHA384: "SHA-384"}


def parse_event_log(log, alg=ALG_SHA256):
    """[(pcr, event type, digest, event data)] of a TCG2 crypto-agile event
    log (the vTPM's binary_bios_measurements), with the digests of the
    algorithm `alg`: ALG_SHA256 (the quoted PCR bank) or ALG_SHA384 (GCE's
    logs have it too; on gcp-tdx it is what the firmware and systemd-stub
    also extend into the RTMRs). The log comes from the VM and is not
    covered by the quote: anything malformed raises Error."""
    if alg not in ALG_NAMES:
        raise Error("event log: no digest algorithm %#x here" % alg)
    try:
        off = 8 + 20
        size = _u32(log, off)
        spec = log[off + 4:off + 4 + size]
        off += 4 + size
        if spec[:15] != b"Spec ID Event03":
            raise Error("not a crypto-agile event log")
        sizes = {}
        for i in range(_u32(spec, 24)):
            a, n = struct.unpack_from("<HH", spec, 28 + 4 * i)
            sizes[a] = n
        want = 32 if alg == ALG_SHA256 else 48
        events = []
        while off < len(log):
            pcr, etype, count = struct.unpack_from("<III", log, off)
            off += 12
            digests = {}
            for _ in range(count):
                a = _u16(log, off)
                if a not in sizes:
                    raise Error("event log: digest of unknown algorithm %#x" % a)
                digests[a] = log[off + 2:off + 2 + sizes[a]]
                off += 2 + sizes[a]
            size = _u32(log, off)
            if off + 4 + size > len(log):
                raise Error("event log: truncated event")
            if etype != EV_NO_ACTION and len(digests.get(alg, b"")) != want:
                raise Error("event log: an event without a %s digest" % ALG_NAMES[alg])
            events.append((pcr, etype, digests.get(alg), log[off + 4:off + 4 + size]))
            off += 4 + size
    except struct.error as e:
        raise Error("event log: truncated (%s)" % e)
    return events


# The CCEL: Google's firmware keeps a log area of LAML bytes (256 KiB on C3),
# filled with 0xFF after the last event; attestd sends the used part, at
# most MAX_CCEL_BYTES of it (crates/protocol/src/evidence.rs).
MAX_CCEL = 1 << 20
MAX_CCEL_BYTES = 256 << 10
MAX_CCEL_EVENTS = 4096


def parse_ccel(log, area=False):
    """([(MR index, event type, SHA-384 digest, event data)], used length)
    of a TD's CC event log: its used part (tdx.ccel_b64 of the evidence),
    or with `area` the whole log area (/sys/firmware/acpi/tables/data/
    CCEL). MR index 0 is MRTD and 1 to 4 are RTMR0 to RTMR3.

    The log is not covered by the quote; only the replay of its digests is
    (replay_ccel). Its rules are those of the verifier's parser
    (crates/protocol/src/ccel.rs: parse, and used_len for `area`): a Spec ID
    event (PCRIndex 0 or 1, 1 to 8 algorithms with distinct IDs and non-zero
    digest sizes, SHA-384 with 48 bytes among them); in every event one
    digest per algorithm in the Spec ID's order; EV_NO_ACTION events with
    zero digests and every other event in RTMR0..3; at most 4096 events.
    The used part ends with its last event. In a log area the events end
    at the first record whose MR index is 0xFFFFFFFF, or where fewer than 4
    bytes remain, and every byte from there on must be 0xFF. Anything else
    raises Error."""
    if len(log) > MAX_CCEL:
        raise Error("CCEL: %d bytes, more than %d" % (len(log), MAX_CCEL))
    try:
        index, etype = struct.unpack_from("<II", log, 0)
        size = _u32(log, 28)
        spec = log[32:32 + size]
        if etype != EV_NO_ACTION or index not in (0, 1) or log[8:28] != bytes(20) or len(spec) != size \
                or size < 29 or spec[:16] != b"Spec ID Event03\0":
            raise Error("CCEL: no Spec ID event (TCG_PCClientPCREvent, Spec ID Event03) at its start")
        n = _u32(spec, 24)
        if not 1 <= n <= 8 or size < 29 + 4 * n or size != 29 + 4 * n + spec[28 + 4 * n]:
            raise Error("CCEL: a Spec ID event of %d bytes with %d algorithms" % (size, n))
        algs = [struct.unpack_from("<HH", spec, 28 + 4 * i) for i in range(n)]
        if (ALG_SHA384, 48) not in algs or len({a for a, _ in algs}) != n:
            raise Error("CCEL: the algorithms %s, without SHA-384 or with one twice"
                        % ", ".join("%#x" % a for a, _ in algs))
        for a, dsize in algs:
            if dsize == 0:
                raise Error("CCEL: the Spec ID event gives algorithm %#x a zero digest size" % a)
        off = 32 + size
        events = []
        while off < len(log):
            if len(log) - off < 4 or log[off:off + 4] == b"\xff\xff\xff\xff":
                if not area:
                    raise Error("CCEL: bytes after the last event (at %d) that are not an event: the used part "
                                "of a log has no 0xFF filler" % off)
                if log[off:].strip(b"\xff"):
                    raise Error("CCEL: bytes other than 0xFF after the last event (at %d)" % off)
                return events, off
            if len(events) == MAX_CCEL_EVENTS:
                raise Error("CCEL: more than %d events" % MAX_CCEL_EVENTS)
            what = "CCEL event %d" % (len(events) + 1)
            index, etype, count = struct.unpack_from("<III", log, off)
            off += 12
            if count != n:
                raise Error("%s: %d digests, the Spec ID event has %d algorithms" % (what, count, n))
            digests = {}
            for a, dsize in algs:
                if _u16(log, off) != a:
                    raise Error("%s: a digest of algorithm %#x where %#x is due" % (what, _u16(log, off), a))
                digests[a] = log[off + 2:off + 2 + dsize]
                off += 2 + dsize
            size = _u32(log, off)
            if off + 4 + size > len(log):
                raise Error("%s: truncated" % what)
            if etype == EV_NO_ACTION:
                if any(any(d) for d in digests.values()) or index > 4:
                    raise Error("%s: an EV_NO_ACTION event with a digest or MR index %d" % (what, index))
            elif not 1 <= index <= 4:
                raise Error("%s: %s in MR index %d, not an RTMR (1 to 4)"
                            % (what, EVENT_TYPES.get(etype, "%#x" % etype), index))
            events.append((index, etype, digests[ALG_SHA384], log[off + 4:off + 4 + size]))
            off += 4 + size
    except struct.error as e:
        raise Error("CCEL: truncated (%s)" % e)
    return events, len(log)


def replay_ccel(events):
    """RTMR0..3 replayed from parse_ccel's events (EV_NO_ACTION skipped)."""
    rtmrs = [bytes(48)] * 4
    for index, etype, digest, _ in events:
        if etype != EV_NO_ACTION:
            rtmrs[index - 1] = _extend384(rtmrs[index - 1], digest)
    return rtmrs


def tdx_quote_fields(quote):
    """The fields of a TD quote (version 4; the TD report body starts at
    byte 48) this module compares. Nothing here verifies the quote."""
    if len(quote) < 48 + 584 or _u16(quote, 0) != 4 or _u32(quote, 4) != 0x81:
        raise Error("not a TD quote (version 4, TEE type 0x81, at least 632 bytes)")
    return {"td_attributes": _u64(quote, 168), "xfam": _u64(quote, 176), "mrtd": quote[184:232],
            "mrowner": quote[280:328], "rtmrs": [quote[376 + 48 * i:424 + 48 * i] for i in range(4)]}


SECURE_BOOT_VARIABLES = ("SecureBoot", "PK", "KEK", "db", "dbx")
# The SHA-384 of the first Secure Boot event of every release: SecureBoot = 1.
SECURE_BOOT_ENABLED = _sha384(variable_event(EFI_GLOBAL_VARIABLE, "SecureBoot", b"\x01"))


def rtmr0_slots(events):
    """The RTMR0 events of a CCEL (MR index 1, EV_NO_ACTION left out) by
    the slots of the RTMR0 template (rtmr0_events): td_hob, cfv,
    secure_boot (5), acpi (3), boot_variables (1 or more) and db_authority,
    as SHA-384 digests. A log of another shape is refused, and so is one
    whose first Secure Boot event is not SecureBoot = 1 (Secure Boot off:
    the authority event is then not the UKI's db entry). Event types and
    data are not covered by the digests: they only show that the log has
    the template's shape; appraisal compares digests by position."""
    evs = [(etype, digest) for index, etype, digest, _ in events if index == 1 and etype != EV_NO_ACTION]
    types = [t for t, _ in evs]
    if types.count(EV_EFI_VARIABLE_AUTHORITY) != 1:
        raise Error("RTMR0 has %d EV_EFI_VARIABLE_AUTHORITY events; the template has 1, the db entry of the UKI"
                    % types.count(EV_EFI_VARIABLE_AUTHORITY))
    head = [EV_EFI_HANDOFF_TABLES2, EV_EFI_PLATFORM_FIRMWARE_BLOB2] + [EV_EFI_VARIABLE_DRIVER_CONFIG] * 5 + \
        [EV_SEPARATOR] + [EV_PLATFORM_CONFIG_FLAGS] * 3
    if len(evs) < len(head) + 2:
        raise Error("RTMR0 has %d events; the template has at least %d" % (len(evs), len(head) + 2))
    want = head + [EV_EFI_VARIABLE_BOOT] * (len(evs) - len(head) - 1) + [EV_EFI_VARIABLE_AUTHORITY]
    for i, (got, due) in enumerate(zip(types, want)):
        if got != due:
            raise Error("RTMR0 event %d is %s where the template has %s"
                        % (i + 1, EVENT_TYPES.get(got, "%#x" % got), EVENT_TYPES[due]))
    digests = [d for _, d in evs]
    if digests[7] != _sha384(SEPARATOR):
        raise Error("RTMR0's separator is not SHA-384(00000000)")
    if digests[2] != SECURE_BOOT_ENABLED:
        raise Error("RTMR0's first Secure Boot event is not SecureBoot = 1 (SHA-384 %s...); the template is "
                    "for Secure Boot on" % SECURE_BOOT_ENABLED.hex()[:16])
    return {"td_hob": digests[0], "cfv": digests[1], "secure_boot": digests[2:7], "acpi": digests[8:11],
            "boot_variables": digests[11:-1], "db_authority": digests[-1]}


def release_rtmr0(release):
    """The release's slots of RTMR0 in a release manifest (tdx.rtmr0: cfv,
    secure_boot, db_authority)."""
    with open(release, encoding="utf-8") as f:
        ref = (json.load(f).get("tdx") or {}).get("rtmr0")
    if not isinstance(ref, dict):
        raise Error("%s has no tdx.rtmr0" % release)

    def digest(value, what):
        if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{96}", value):
            raise Error("%s: tdx.rtmr0.%s is not 96 lowercase hex digits" % (release, what))
        return bytes.fromhex(value)

    sb = ref.get("secure_boot")
    if not isinstance(sb, list) or len(sb) != 5:
        raise Error("%s: tdx.rtmr0.secure_boot does not have 5 digests" % release)
    return {"cfv": digest(ref.get("cfv"), "cfv"),
            "secure_boot": [digest(v, "secure_boot[%d]" % i) for i, v in enumerate(sb)],
            "db_authority": digest(ref.get("db_authority"), "db_authority")}


def release_slot_differences(slots, expected):
    """The release slots (rtmr0_slots) that differ from `expected`
    (release_rtmr0), by name."""
    out = [] if slots["cfv"] == expected["cfv"] else ["cfv"]
    out += ["secure_boot[%d] (%s)" % (i, name) for i, name in enumerate(SECURE_BOOT_VARIABLES)
            if slots["secure_boot"][i] != expected["secure_boot"][i]]
    return out + ([] if slots["db_authority"] == expected["db_authority"] else ["db_authority"])


# The label of a host entry: the rule of the manifest (crates/protocol/src/
# manifest.rs, TdxHostReference::validate), which scripts/lib/
# build-checks.sh (tdx_hosts_problem) and record-golden.sh --add-host apply
# too: 1 to 64 ASCII letters, digits, '.', '_' and '-', starting with a
# letter or digit. Use it with fullmatch (no trailing newline).
HOST_LABEL = re.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)


def host_entry(label, slots, quote):
    """An rtmr0 host entry (platforms/gcp-tdx/rtmr0-hosts.json, the
    manifest's tdx.rtmr0.hosts) from rtmr0_slots and tdx_quote_fields: the
    host's slots and the TD configuration the host chose."""
    if not HOST_LABEL.fullmatch(label):
        raise Error("host label %r is not 1 to 64 ASCII letters, digits, '.', '_' and '-' starting with a letter "
                    "or digit" % label)
    return {
        "label": label,
        "td_hob": slots["td_hob"].hex(),
        "acpi": [[d.hex() for d in slots["acpi"]]],
        "boot_variables": [d.hex() for d in slots["boot_variables"]],
        "td_attributes": "%016x" % quote["td_attributes"],
        "xfam": "%016x" % quote["xfam"],
    }


def sp800_155_rim(data):
    """(RIMLocatorType, RIMLocator) of an SP800-155 Event3 (TCG PC Client
    PFP, an EV_NO_ACTION event naming the platform's reference integrity
    manifest; GCE's names its firmware binary), or None for other data."""
    if not data.startswith(b"SP800-155 Event3"):
        return None
    off = 16 + 4 + 16
    for _ in range(4):  # platform manufacturer, model and version, firmware manufacturer
        off += 1 + data[off]
    off += 4
    off += 1 + data[off]  # firmware version
    kind, size = struct.unpack_from("<II", data, off)
    locator = data[off + 8:off + 8 + size]
    if len(locator) != size:
        raise Error("a truncated SP800-155 Event3")
    return kind, locator


def firmware_reference(events):
    """The URIs of the firmware references the SP800-155 events of a CCEL
    name (Google's: https://storage.googleapis.com/gce_tcb_integrity/
    ovmf_x64_csm/<SHA-384>.fd.signed). Not measured: a hint only."""
    out = []
    for _, etype, _, data in events:
        if etype == EV_NO_ACTION:
            try:
                rim = sp800_155_rim(data)
            except (Error, IndexError, struct.error):
                continue
            if rim and rim[0] == 1:  # a URI
                out.append(_printable(rim[1].rstrip(b"\0").decode("latin-1")))
    return out


def _printable(text):
    """Text from the event log, safe to print: every character that is not
    printable as is (escape sequences included) is written as \\xNN."""
    return "".join(c if c.isprintable() else "\\x%02x" % ord(c) if ord(c) < 256 else "\\u%04x" % ord(c)
                   for c in text)


def describe_event(etype, data):
    """One line about an event's data, for the registers this module
    predicts, safe to print."""
    try:
        return _printable(_describe_event(etype, data))
    except (struct.error, ValueError, IndexError) as e:
        return "%d bytes (malformed: %s)" % (len(data), e)


def _text(data):
    """Event text: UTF-16 if every other byte is NUL, else Latin-1."""
    if len(data) >= 2 and len(data) % 2 == 0 and not any(data[1::2]):
        return data.decode("utf-16-le")
    return data.decode("latin-1")


def _describe_event(etype, data):
    if etype in (0x80000001, 0x800000E0):
        name_len, data_len = struct.unpack_from("<QQ", data, 16)
        name = data[32:32 + 2 * name_len].decode("utf-16-le", "replace")
        value = data[32 + 2 * name_len:32 + 2 * name_len + data_len]
        if name == "SecureBoot":
            return "SecureBoot = %s" % value.hex()
        if etype == 0x800000E0:
            data = value[16:]
            what = "SHA-256 %s" % data.hex() if len(data) == 32 else "%d bytes, sha256 %s" % (len(data), _sha(data).hex())
            return "authority from %s: owner %s, %s" % (name, uuid.UUID(bytes_le=value[:16]), what)
        try:
            entries = check_esl(value)
        except Error:
            return "%s: %d bytes (not signature lists)" % (name, len(value))
        kinds = {}
        for t, owner, _ in entries:
            key = ("SHA256" if t == EFI_CERT_SHA256 else "X509" if t == EFI_CERT_X509 else str(t), str(owner))
            kinds[key] = kinds.get(key, 0) + 1
        return "%s: %d bytes, sha256 %s, %s" % (name, len(value), _sha(value).hex(), ", ".join(
            "%d %s owned by %s" % (n, k[0], k[1]) for k, n in sorted(kinds.items())))
    if etype == EV_EFI_VARIABLE_BOOT:
        name_len, data_len = struct.unpack_from("<QQ", data, 16)
        name = data[32:32 + 2 * name_len].decode("utf-16-le", "replace")
        value = data[32 + 2 * name_len:32 + 2 * name_len + data_len]
        if name == "BootOrder":
            return "BootOrder = %s" % ",".join("%04X" % _u16(value, i) for i in range(0, len(value) - 1, 2))
        description = value[6:].decode("utf-16-le", "replace").split("\0")[0]
        return "%s: %r" % (name, description)
    if etype == EV_NO_ACTION:
        rim = sp800_155_rim(data)
        if rim is None:
            return "%d bytes" % len(data)
        kind, locator = rim
        if kind == 3 and len(locator) > 16:  # a UEFI variable: GUID, then its name
            where = "variable %s %s" % (uuid.UUID(bytes_le=locator[:16]), _text(locator[16:]).split("\0")[0])
        else:
            where = _text(locator).rstrip("\0")
        return "SP800-155 Event3, reference manifest locator (type %d) %s" % (kind, where)
    if etype == EV_EFI_PLATFORM_FIRMWARE_BLOB2:
        n = data[0]
        base, length = struct.unpack_from("<QQ", data, 1 + n)
        return "%s at %#x, %d bytes" % (data[1:1 + n].decode("latin-1").rstrip("\0"), base, length)
    if etype == EV_EFI_HANDOFF_TABLES2:
        n = data[0]
        return "%s, %d tables" % (data[1:1 + n].decode("latin-1").rstrip("\0"), _u64(data, 1 + n))
    if etype in (0x5, 0xA, 0xD, 0x80000007):
        return _text(data).rstrip("\0")
    return "%d bytes" % len(data)


def _inputs(uki, sb_dir):
    """The UKI's Authenticode hash and what GCE enrolls: PK and KEK
    certificates, db and dbx signature lists."""
    app = authenticode_sha256(_read(uki))
    return app, {
        "PK": _read(os.path.join(sb_dir, "PK.der")),
        "KEK": _read(os.path.join(sb_dir, "KEK.der")),
        "db": esl_sha256(app),
        "dbx": variable_lists(_read(os.path.join(sb_dir, "dbx.bin"))),
    }


def artifacts(uki, sb_dir=SECUREBOOT_DIR):
    app, enrolled = _inputs(uki, sb_dir)
    out = {"uki-authenticode": app.hex()}
    for name in ("db", "PK", "KEK", "dbx"):
        out["secure-boot-" + name.lower()] = _sha(enrolled[name]).hex()
    return out


def _check_release(release, uki, sb_dir):
    """The manifest `release` must have the Secure Boot artifacts this UKI
    and `sb_dir` give."""
    with open(release, encoding="utf-8") as f:
        recorded = json.load(f).get("artifacts", {})
    for k, v in artifacts(uki, sb_dir).items():
        if recorded.get(k) != v:
            raise Error("%s: artifacts[%r] is %r; this build and %s give %s"
                        % (release, k, recorded.get(k), sb_dir, v))


def predict(platform, uki, disk=None, sb_dir=SECUREBOOT_DIR, release=None):
    app, enrolled = _inputs(uki, sb_dir)
    if release is not None:
        _check_release(release, uki, sb_dir)
    pcrs = {"7": pcr7(enrolled["PK"], enrolled["KEK"], enrolled["db"], enrolled["dbx"],
                      VOPENSHELL_OWNER.bytes_le + app)}
    if platform == "gcp-snp":
        pcrs["4"] = pcr4_snp(app)
    elif platform == "gcp-tdx":
        if disk is None:
            raise Error("gcp-tdx: --disk is needed (the GPT is measured into PCR 2)")
        pcrs["2"] = pcr2_tdx(gpt_event(disk), app)
    else:
        raise Error("unknown platform %r" % platform)
    # systemd-stub extends PCR 12 with credentials and add-ons and PCR 13
    # with system and configuration extensions found on the ESP; the build's
    # ESP has none, so both stay zero.
    pcrs["12"] = pcrs["13"] = bytes(32)
    return {k: v.hex() for k, v in sorted(pcrs.items(), key=lambda kv: int(kv[0]))}


def rtmr(uki, disk, sb_dir=SECUREBOOT_DIR, release=None):
    """What the build determines of the TD's registers on gcp-tdx (see the
    module's header): RTMR1, RTMR2, the UKI's Authenticode SHA-384, and the
    release's slots of the RTMR0 template."""
    app, enrolled = _inputs(uki, sb_dir)
    if release is not None:
        _check_release(release, uki, sb_dir)
    data = _read(uki)
    app384 = authenticode_sha384(data)
    ref = rtmr0_release(enrolled["PK"], enrolled["KEK"], enrolled["db"], enrolled["dbx"],
                        VOPENSHELL_OWNER.bytes_le + app)
    return {
        "rtmr1": rtmr1_tdx(gpt_event(disk), app384).hex(),
        "rtmr2": rtmr2_tdx(data).hex(),
        "uki_authenticode_sha384": app384.hex(),
        "rtmr0": {"secure_boot": [d.hex() for d in ref["secure_boot"]], "db_authority": ref["db_authority"].hex()},
    }


# Evidence files are at most a few MiB (the endpoint's limit is 4 MiB).
MAX_EVIDENCE = 16 << 20
# A TD quote is at most MAX_TDX_QUOTE_LEN bytes in evidence
# (crates/protocol/src/evidence.rs; about 6 KiB on C3).
MAX_TDX_QUOTE = 16 << 10


def _read_bounded(path, limit):
    with open(path, "rb") as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise Error("%s has more than %d bytes" % (path, limit))
    return raw


def read_ccel(path, quote_path=None):
    """(CCEL, TD quote or None, whether the CCEL is a whole log area) from a
    saved evidence file (tdx.ccel_b64, the used part of the log, and
    tdx.quote_b64) or from a CCEL log area and, optionally, a raw quote.
    The sizes are bounded as the verifier bounds them in evidence."""
    raw = _read_bounded(path, MAX_EVIDENCE)
    if raw[:1] != b"{":
        return raw, None if quote_path is None else _read_bounded(quote_path, MAX_TDX_QUOTE), True
    if quote_path is not None:
        raise Error("--quote is for a CCEL file; %s is evidence, with its own quote" % path)
    try:
        tdx = json.loads(raw.decode("utf-8")).get("tdx")
        if not isinstance(tdx, dict) or not isinstance(tdx.get("quote_b64"), str):
            raise Error("%s has no tdx.quote_b64 (not gcp-tdx evidence)" % path)
        if not isinstance(tdx.get("ccel_b64"), str):
            raise Error("%s has no tdx.ccel_b64 (collect the evidence with --with-ccel)" % path)
        log, quote = base64.b64decode(tdx["ccel_b64"], validate=True), base64.b64decode(tdx["quote_b64"], validate=True)
    except (ValueError, AttributeError) as e:
        raise Error("%s: not evidence JSON with base64 fields (%s)" % (path, e))
    for what, value, limit in (("tdx.ccel_b64", log, MAX_CCEL_BYTES), ("tdx.quote_b64", quote, MAX_TDX_QUOTE)):
        if len(value) > limit:
            raise Error("%s: %s has %d bytes, more than %d" % (path, what, len(value), limit))
    return log, quote, False


def ccel_command(a):
    """The ccel subcommand (see the module's header). Its exit status is 1
    if the replay differs from the quote, RTMR0 does not follow the
    template, or a release slot differs from --release."""
    if a.host_entry is not None and a.release is None:
        raise Error("--host-entry needs --release (the release.json of the image the TD booted): a host entry "
                    "is printed only when the release's slots of RTMR0 (CFV, Secure Boot, db authority) are "
                    "the manifest's")
    log, quote, area = read_ccel(a.input, a.quote)
    events, used = parse_ccel(log, area)
    q = tdx_quote_fields(quote) if quote is not None else None
    replayed = replay_ccel(events)
    differ = [i for i in range(4) if q is not None and replayed[i] != q["rtmrs"][i]]
    try:
        slots, template_error = rtmr0_slots(events), None
    except Error as e:
        slots, template_error = None, str(e)
    expected = release_rtmr0(a.release) if a.release else None
    differences = release_slot_differences(slots, expected) if slots and expected else []

    if a.host_entry is not None:
        if q is None:
            raise Error("--host-entry needs the quote (evidence, or --quote): it holds the TD attributes and XFAM")
        if differ:
            raise Error("no host entry: the replay of the CCEL is not the quoted %s"
                        % ", ".join("RTMR%d" % i for i in differ))
        if template_error:
            raise Error("no host entry: %s" % template_error)
        if differences:
            raise Error("no host entry: the release's slots %s differ from %s, which is not a host difference"
                        % (", ".join(differences), a.release))
        print(json.dumps(host_entry(a.host_entry, slots, q), indent=2))
        return 0

    for index, etype, digest, data in events:
        print("MR %d %-34s %s  %s" % (index, EVENT_TYPES.get(etype, hex(etype)), digest.hex()[:16],
                                      describe_event(etype, data)))
    print("%d events in %d bytes" % (len(events), used))
    for i in range(4):
        quoted = "" if q is None else ", quoted %s%s" % (q["rtmrs"][i].hex(), "  DIFFERENT" if i in differ else "")
        print("RTMR%d replayed %s%s" % (i, replayed[i].hex(), quoted))
    for uri in firmware_reference(events):
        print("firmware named by an SP800-155 event (not measured): %s" % uri)
    if q is not None:
        print("MRTD %s, TD attributes %016x, XFAM %016x (from the quote, not verified here)"
              % (q["mrtd"].hex(), q["td_attributes"], q["xfam"]))
    if template_error:
        print("RTMR0 does not follow the template: %s" % template_error)
    else:
        print("RTMR0 template slots:")
        for name in ("td_hob", "cfv", "secure_boot", "acpi", "boot_variables", "db_authority"):
            value = slots[name]
            print("  %-14s %s" % (name, ", ".join(d.hex() for d in value) if isinstance(value, list) else value.hex()))
        if expected is not None:
            print("release slots: %s" % ("as in %s" % a.release if not differences else
                                          "%s differ from %s" % (", ".join(differences), a.release)))
    return 1 if differ or template_error or differences else 0


# --- command line -------------------------------------------------------------------------------

def main(argv):
    ap = argparse.ArgumentParser(prog="secureboot.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check-dependencies")
    p = sub.add_parser("authenticode")
    p.add_argument("pe")
    p = sub.add_parser("roothash")
    p.add_argument("uki")
    p.add_argument("--roothash-file")
    p = sub.add_parser("db")
    p.add_argument("hash")
    p.add_argument("out")
    p.add_argument("--dir", default=SECUREBOOT_DIR)
    p = sub.add_parser("artifacts")
    p.add_argument("uki")
    p.add_argument("--dir", default=SECUREBOOT_DIR)
    p = sub.add_parser("certs")
    p.add_argument("dir")
    p.add_argument("--check", action="store_true")
    p = sub.add_parser("lists")
    p.add_argument("file")
    p.add_argument("out")
    p = sub.add_parser("check-disk")
    p.add_argument("disk")
    p = sub.add_parser("predict")
    p.add_argument("--platform", required=True, choices=("gcp-snp", "gcp-tdx"))
    p.add_argument("--uki", required=True)
    p.add_argument("--disk")
    p.add_argument("--dir", default=SECUREBOOT_DIR)
    p.add_argument("--release")
    p = sub.add_parser("check-image")
    p.add_argument("image")
    p.add_argument("db")
    p = sub.add_parser("events")
    p.add_argument("evidence")
    p.add_argument("pcr", nargs="*", type=int)
    p = sub.add_parser("rtmr")
    p.add_argument("--uki", required=True)
    p.add_argument("--disk", required=True)
    p.add_argument("--dir", default=SECUREBOOT_DIR)
    p.add_argument("--release")
    p = sub.add_parser("firmware")
    p.add_argument("fd")
    p.add_argument("--expect-sha384", required=True)
    p = sub.add_parser("ccel")
    p.add_argument("input")
    p.add_argument("--quote")
    p.add_argument("--release")
    p.add_argument("--host-entry", metavar="LABEL")
    a = ap.parse_args(argv[1:])

    if a.cmd == "check-dependencies":
        _lief()
    elif a.cmd == "authenticode":
        print(authenticode_sha256(_read(a.pe)).hex())
    elif a.cmd == "roothash":
        print(roothash(a.uki, a.roothash_file))
    elif a.cmd == "db":
        try:
            digest = bytes.fromhex(a.hash)
        except ValueError:
            raise Error("not a hex SHA-256: %r" % a.hash)
        with open(a.out, "wb") as f:
            f.write(auth_variable(esl_sha256(digest), _read(os.path.join(a.dir, "KEK.der"))))
    elif a.cmd == "artifacts":
        print(json.dumps(artifacts(a.uki, a.dir), indent=2))
    elif a.cmd == "certs":
        for name, der in certificates().items():
            path = os.path.join(a.dir, name)
            if a.check:
                if _read(path) != der:
                    raise Error("%s is not the certificate secureboot.py derives" % path)
            else:
                with open(path, "wb") as f:
                    f.write(der)
        if a.check:
            print("PK.der and KEK.der in %s are the derived certificates" % a.dir)
    elif a.cmd == "lists":
        with open(a.out, "wb") as f:
            f.write(variable_lists(_read(a.file)))
    elif a.cmd == "check-disk":
        print(check_disk(a.disk))
    elif a.cmd == "predict":
        print(json.dumps(predict(a.platform, a.uki, a.disk, a.dir, a.release), indent=2))
    elif a.cmd == "check-image":
        with open(a.image, encoding="utf-8") as f:
            check_image(json.load(f), _read(a.db))
    elif a.cmd == "events":
        with open(a.evidence, encoding="utf-8") as f:
            tpm = json.load(f)["tpm"]
        replayed = {}
        for pcr, etype, digest, data in parse_event_log(base64.b64decode(tpm["event_log_b64"])):
            if etype == 0x3:  # EV_NO_ACTION is not extended
                continue
            replayed[pcr] = _extend(replayed.get(pcr, bytes(32)), digest)
            if not a.pcr or pcr in a.pcr:
                print("PCR %-2d %-34s %s  %s" % (pcr, EVENT_TYPES.get(etype, hex(etype)), digest.hex()[:16],
                                                describe_event(etype, data)))
        for pcr in sorted(a.pcr or replayed):
            quoted = tpm.get("pcrs", {}).get(str(pcr))
            got = replayed.get(pcr, bytes(32)).hex()
            print("PCR %-2d replayed %s, quoted %s%s" % (pcr, got, quoted, "" if got == quoted else "  DIFFERENT"))
    elif a.cmd == "rtmr":
        print(json.dumps(rtmr(a.uki, a.disk, a.dir, a.release), indent=2))
    elif a.cmd == "firmware":
        with open(a.fd, "rb") as f:
            fw = f.read(MAX_FIRMWARE + 1)
        print(json.dumps(firmware(fw, a.expect_sha384), indent=2))
    elif a.cmd == "ccel":
        return ccel_command(a)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (OSError, Error) as e:
        sys.stderr.write("secureboot.py: %s\n" % e)
        sys.exit(1)
