#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks what platforms/gcp-snp/deploy/cleanup.sh selects, deletes and
# keeps, without a cloud project. VOS_GCLOUD is a stateful gcloud stub that
# keeps a project in a JSON file: instances with their attached disks,
# disks, images, networks, subnets, firewall rules, addresses, Artifact
# Registry repositories and a bucket with the number of its project. It evaluates the listing filters the
# script sends, hides deprecated images unless --show-deprecated is given,
# refuses what GCE refuses (deleting a disk, subnet or network still in
# use, also a subnet with an address in it, and an address given an empty
# --region), applies --keep-disks and --delete-disks as gcloud does (its
# AutoDeleteMustBeChanged) and deletes a disk with its instance only if the
# disk is set to auto-delete and no other instance uses it. It also reads
# its standard input, as a gcloud prompt would, and notes any data it got.
# A `gcloud` first in PATH fails if it is ever called, CLOUDSDK_CONFIG is an
# empty directory, and VOS_GCP_PROJECT is test-fixture.
#
# The fixture: vos-private-gw-20261012-1000 (SEV-SNP) with its boot disk
# (auto-delete), a vos-* data disk, three disks of other names, one of them
# set to auto-delete, and two disks that the instance alb-controlplane (no
# vos- name) also uses, one of them named vos-*;
# vos-test-private-20261012-1100 (SEV-SNP) whose boot disk is not set to
# auto-delete; vos-private-tdx-gw-20261012-1200 (TDX);
# vos-helper-20261012-1300, whose boot disk helper-boot has another name;
# two unattached vos-* disks; images, two of them deprecated (DEPRECATED,
# OBSOLETE), staging objects, an address in the subnet vos-us-central1 and
# a global vos-* address; networks vos-vpc (the default VOS_NETWORK, with
# subnets in two regions) and vos-other-vpc (another run's, with its own
# subnet and firewall rule); the repositories of three test runs
# (vos-test-20261012-1100 and vos-test-tdx-20261012-1200 in us-central1,
# vos-test-20261011-0900 in europe-west4), and vos-images and prod-docker,
# which are not.
#
#   1. The dry run changes nothing and prints, for each attached disk, what
#      happens to it; --yes then makes exactly the deletions the dry run
#      printed, in the same order, and the summaries agree. Afterwards every
#      disk of another name survives (also one set to auto-delete), and so
#      does the vos-* disk that alb-controlplane still uses; the vos-* boot
#      disk that was not set to auto-delete is deleted by name; the
#      deprecated vos-* images are deleted; the address goes before its
#      subnet, and the global address is deleted with --global;
#      vos-other-vpc's network, subnet and firewall rule are untouched;
#      the test runs' repositories are deleted by name and location, the
#      other two left.
#   2. --platform gcp-snp --name-contains (one VM, and its run's
#      repository) and --platform gcp-tdx delete only that selection, again
#      exactly as their dry runs print; a vos-tdx disk that an SEV-SNP
#      instance also uses is kept.
#   3. VOS_NETWORK=vos-other-vpc deletes that network with its subnet and
#      rule and keeps vos-vpc's; a firewall rule of another name on the
#      network keeps the network, with a warning, in the dry run as in the
#      run. Listings that return the rules and subnets of other networks
#      too (a filter not applied) delete none of them. A VOS_NETWORK not
#      named vos-* is refused before any gcloud call.
#   4. A listing or description that fails (an expired login, a missing
#      permission on one listing, a project that is not found, an
#      aggregated listing that misses a zone, a bucket that cannot be read,
#      also with --bucket, a repository listing refused) stops the script
#      with an error before it deletes anything, in the dry run and with
#      --yes; the shared listings are not made with --platform.
#   5. A bucket that does not exist (gcloud's current and older 404 text)
#      and an empty images/ prefix are not errors; --bucket deletes the
#      bucket and counts it.
#   6. A deletion that fails stops the script, which lists what it deleted
#      before.
#   7. An instance that another run deletes between the listing and its
#      description is skipped; a local SSD gets a warning.
#   8. A bucket of VOS_BUCKET's name in another project (bucket names are
#      global) stops the script before it deletes anything, in the dry run,
#      with --yes, with --bucket and with --platform gcp-snp; so do a
#      project number that cannot be read and a bucket describe that shows
#      no project number.
#   9. A project without the Artifact Registry API (gcloud's
#      SERVICE_DISABLED answer) has no repositories: said, not an error,
#      everything else deleted as before. A listing of repositories that
#      fails names --keep-repositories, which neither lists nor deletes
#      them and deletes everything else.
# Throughout, no gcloud call reads data from its standard input (the
# script's listings must not feed gcloud), and the real gcloud is never
# called.
#
# Usage: tests/gcp/test-cleanup.sh

# The bash -c scripts and jq programs are single-quoted on purpose: they
# expand in the child shell or in jq.
# shellcheck disable=SC2016
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
case "${1:-}" in
	"") ;;
	-h | --help)
		sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
		exit 0
		;;
	*)
		echo "unknown argument: $1" >&2
		exit 2
		;;
esac
cleanup="${here}/../../platforms/gcp-snp/deploy/cleanup.sh"
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/guard" "$tmp/cloudsdk"
cat >"$tmp/guard/gcloud" <<'EOF'
#!/bin/sh
echo "the real gcloud was called: $*" >>"${GUARD_LOG:?}"
exit 97
EOF
chmod 0755 "$tmp/guard/gcloud"

cat >"$tmp/gcloud" <<'EOF'
#!/usr/bin/env python3
# A stateful gcloud for tests/gcp/test-cleanup.sh (see its header).
import json, os, re, sys

argv = sys.argv[1:]
log = open(os.environ["STUB_LOG"], "a")
log.write(" ".join(argv) + "\n")
if not os.isatty(0):
    data = sys.stdin.buffer.read()
    if data:
        log.write("  STDIN: read %d bytes\n" % len(data))
log.flush()
path = os.environ["STUB_STATE"]
st = json.load(open(path))
PROJECT = "test-fixture"
PROJECT_NUMBER = "123456789012"
API = "https://www.googleapis.com/compute/v1/projects/%s/" % PROJECT

WORDS = {"compute", "instances", "disks", "images", "firewall-rules", "networks", "subnets",
         "addresses", "list", "describe", "delete", "storage", "buckets", "ls", "rm", "projects",
         "artifacts", "repositories"}
cmd = []
for a in argv:
    if a not in WORDS:
        break
    cmd.append(a)
rest = argv[len(cmd):]
pos = [a for a in rest if not a.startswith("-")]
line = " ".join(argv)


def opt(name):
    for i, a in enumerate(argv):
        if a == name and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def fail(msg):
    sys.stderr.write("ERROR: (gcloud.%s) %s\n" % (".".join(cmd), msg))
    sys.exit(1)


def save():
    json.dump(st, open(path, "w"), indent=1, sort_keys=True)


def note(msg):
    log.write("  " + msg + "\n")


# Injected failures: STUB_FAIL holds command prefixes, one per line ("*":
# every call), that fail for a missing permission, or with
# STUB_FAIL_KIND=project as for a project that does not exist; STUB_PARTIAL
# one aggregated listing whose zone does not answer.
for prefix in os.environ.get("STUB_FAIL", "").splitlines():
    if prefix and (prefix == "*" or line.startswith(prefix)):
        if cmd[0] == "storage":
            fail("HTTPError 403: tester@example.com does not have storage.buckets.get access to the Google "
                 "Cloud Storage bucket. Permission 'storage.buckets.get' denied on resource (or it may not exist).")
        if cmd[0] == "projects":
            fail("[tester@example.com] does not have permission to access projects instance [%s] (or it may "
                 "not exist): The caller does not have permission" % PROJECT)
        if os.environ.get("STUB_FAIL_KIND") == "project":
            fail("Could not fetch resource:\n - The resource 'projects/%s' was not found" % PROJECT)
        fail("Could not fetch resource:\n - Required 'compute.%s.%s' permission for 'projects/%s'"
             % (cmd[1], cmd[-1], PROJECT))
partial = os.environ.get("STUB_PARTIAL", "")
partial = bool(partial) and line.startswith(partial)
if partial and os.environ.get("CLOUDSDK_COMPUTE_ALLOW_PARTIAL_ERROR", "").lower() == "false":
    fail("Some requests did not succeed:\n - Internal error in zone us-central1-a")


def users(disk):
    return [n for n, i in st["instances"].items() if any(d["name"] == disk for d in i["disks"])]


def drop(key):  # deletes an instance, and the disks that go with it
    inst = st["instances"].pop(key)
    for d in inst["disks"]:
        if d["autoDelete"] and not users(d["name"]):
            del st["disks"][d["name"]]
            note("deleted disk %s with instance %s" % (d["name"], key))


def attached(d):  # an instance's disk; a local SSD (type SCRATCH) has no source
    r = {"deviceName": d["name"], "boot": d["boot"], "autoDelete": d["autoDelete"], "type": d.get("type", "PERSISTENT")}
    if r["type"] == "PERSISTENT":
        r["source"] = API + "zones/%s/disks/%s" % (st["disks"][d["name"]]["zone"], d["name"])
    return r


def render(kind, key):
    o = st[kind][key]
    if kind == "instances":
        z = o["zone"]
        return {"name": key, "zone": API + "zones/" + z, "selfLink": API + "zones/%s/instances/%s" % (z, key),
                "labels": o.get("labels", {}),
                "confidentialInstanceConfig": {"confidentialInstanceType": o.get("cc", "")},
                "networkInterfaces": [{"subnetwork": API + "regions/%s/subnetworks/%s" % tuple(o["subnet"].split("/"))}],
                "disks": [attached(d) for d in o["disks"]]}
    if kind == "disks":
        z = o["zone"]
        r = {"name": key, "zone": API + "zones/" + z, "selfLink": API + "zones/%s/disks/%s" % (z, key),
             "labels": o.get("labels", {})}
        if o.get("image"):
            r["sourceImage"] = API + "global/images/" + o["image"]
        u = users(key)
        if u:
            r["users"] = [API + "zones/%s/instances/%s" % (st["instances"][n]["zone"], n) for n in u]
        return r
    if kind in ("subnets", "addresses"):
        region, name = key.split("/")
        r = {"name": name, "labels": o.get("labels", {})}
        if region != "global":  # a global address has no region
            r["region"] = API + "regions/" + region
        if kind == "subnets":
            r["network"] = API + "global/networks/" + o["network"]
        return r
    r = {"name": key, "labels": o.get("labels", {})}
    if kind == "firewalls":
        r["network"] = API + "global/networks/" + o["network"]
    if kind == "images" and o.get("deprecated"):
        r["deprecated"] = {"state": o["deprecated"]}
    return r


def get(o, k):
    for part in k.split("."):
        o = o.get(part) if isinstance(o, dict) else None
    return o


def split_top(s, sep):
    parts, depth, cur, i = [], 0, "", 0
    while i < len(s):
        if s[i] == "(":
            depth += 1
        elif s[i] == ")":
            depth -= 1
        if depth == 0 and s.startswith(sep, i):
            parts.append(cur)
            cur, i = "", i + len(sep)
            continue
        cur += s[i]
        i += 1
    return parts + [cur]


def wrapped(s):  # "( ... )" with the first parenthesis closed only at the end
    depth = 0
    for i, c in enumerate(s):
        depth += (c == "(") - (c == ")")
        if depth == 0:
            return i == len(s) - 1 and i > 0
    return False


def matches(o, expr):
    expr = expr.strip()
    if wrapped(expr):
        return matches(o, expr[1:-1])
    for sep, comb in ((" OR ", any), (" AND ", all)):
        parts = split_top(expr, sep)
        if len(parts) > 1:
            return comb(matches(o, p) for p in parts)
    if expr == "-users:*":
        return not o.get("users")
    m = re.fullmatch(r"([\w.]+)~(.*)", expr)
    if m:
        return re.search(m.group(2), str(get(o, m.group(1)) or "")) is not None
    m = re.fullmatch(r"([\w.]+)=(.*)", expr)
    if m:
        return str(get(o, m.group(1))) == m.group(2)
    sys.stderr.write("stub: unknown filter %r\n" % expr)
    sys.exit(2)


def show(objs, single=False):
    fmt = opt("--format") or ""
    if fmt == "json":
        print(json.dumps(objs[0] if single else objs, indent=1))
        return
    m = re.fullmatch(r"value\((.*)\)", fmt)
    if not m:
        sys.stderr.write("stub: unknown format %r\n" % fmt)
        sys.exit(2)
    for o in objs:
        cols = []
        for k in m.group(1).split(","):
            base = k.endswith(".basename()")
            v = get(o, k[: -len(".basename()")] if base else k) or ""
            cols.append(v.rsplit("/", 1)[-1] if base else str(v))
        print("\t".join(cols))


KIND = {"instances": "instances", "disks": "disks", "images": "images", "firewall-rules": "firewalls",
        "networks": "networks", "subnets": "subnets", "addresses": "addresses"}

if cmd[0] == "compute":
    kind = KIND[cmd[-2]]
    verb = cmd[-1]
    if verb == "list":
        # STUB_IGNORE_FILTER: resource types (firewall-rules,subnets) whose
        # listing returns everything, whatever the filter says.
        flt = opt("--filter") or "name~."
        if cmd[-2] in os.environ.get("STUB_IGNORE_FILTER", "").split(","):
            flt = "name~."
        objs = [render(kind, k) for k in sorted(st[kind])]
        objs = [o for o in objs if matches(o, flt)]
        # As gcloud: an image listing hides deprecated images (any state but
        # ACTIVE) unless --show-deprecated is given.
        if kind == "images" and "--show-deprecated" not in argv:
            objs = [o for o in objs if get(o, "deprecated.state") in (None, "ACTIVE")]
        if partial:
            sys.stderr.write("WARNING: Some requests did not succeed:\n - Internal error in zone us-central1-a\n")
            objs = [o for o in objs if not o.get("zone", "").endswith("/us-central1-a")]
        show(objs)
        sys.exit(0)
    name = pos[0]
    key = name
    if kind == "addresses" and "--global" in argv:
        key = "global/" + name
    elif kind in ("subnets", "addresses"):
        if not opt("--region"):  # gcloud cannot parse an empty --region
            fail("could not parse resource []")
        key = opt("--region") + "/" + name
    where = {"instances": "zones/%s/instances" % opt("--zone"), "disks": "zones/%s/disks" % opt("--zone"),
             "images": "global/images", "firewalls": "global/firewalls", "networks": "global/networks",
             "subnets": "regions/%s/subnetworks" % opt("--region"),
             "addresses": "global/addresses" if key.startswith("global/") else "regions/%s/addresses" % opt("--region")}[kind]
    ref = "projects/%s/%s/%s" % (PROJECT, where, name)
    # STUB_GONE: instances that another run deletes after the listing, just
    # before this describe.
    if kind == "instances" and verb == "describe" and key in st["instances"] and \
            name in os.environ.get("STUB_GONE", "").split():
        drop(key)
        save()
    if key not in st[kind] or (kind in ("instances", "disks") and st[kind][key]["zone"] != opt("--zone")):
        fail("Could not fetch resource:\n - The resource '%s' was not found" % ref)
    if verb == "describe":
        show([render(kind, key)], single=True)
        sys.exit(0)
    assert verb == "delete" and "--quiet" in argv, line
    if kind == "instances":
        inst = st["instances"][key]
        keep, delete = opt("--keep-disks"), opt("--delete-disks")
        for d in inst["disks"]:
            if d.get("type") == "SCRATCH":
                sys.stderr.write("stub: deleting an instance with a local SSD is not modelled\n")
                sys.exit(2)
            change = {"all": d["autoDelete"], "data": d["autoDelete"] and not d["boot"],
                      "boot": d["autoDelete"] and d["boot"]}.get(keep, False) or \
                     {"all": not d["autoDelete"], "data": not d["autoDelete"] and not d["boot"],
                      "boot": not d["autoDelete"] and d["boot"]}.get(delete, False)
            if change:
                d["autoDelete"] = not d["autoDelete"]
                note("set auto-delete of disk %s to %s" % (d["name"], d["autoDelete"]))
        drop(key)
    elif kind == "disks" and users(key):
        fail("Could not fetch resource:\n - The disk resource '%s' is already being used by '%s'" % (ref, users(key)[0]))
    elif kind == "subnets" and (any(i["subnet"] == key for i in st["instances"].values()) or
                                any(a.get("subnet") == key for a in st["addresses"].values())):
        fail("Could not fetch resource:\n - The subnetwork resource '%s' is already being used" % ref)
    elif kind == "networks":
        on = [f for f, v in st["firewalls"].items() if v["network"] == key] + \
             [s for s, v in st["subnets"].items() if v["network"] == key]
        if on:
            fail("Could not fetch resource:\n - The network resource '%s' is already being used by '%s'" % (ref, on[0]))
    if kind != "instances":
        del st[kind][key]
    save()
    sys.exit(0)

# Artifact Registry repositories, keyed LOCATION/NAME. STUB_AR_DISABLED:
# the project has not enabled the API.
if cmd[:2] == ["artifacts", "repositories"]:
    if os.environ.get("STUB_AR_DISABLED"):
        fail("PERMISSION_DENIED: Artifact Registry API has not been used in project %s before or it is "
             "disabled. Enable it by visiting https://console.developers.google.com/apis/api/"
             "artifactregistry.googleapis.com/overview?project=%s then retry.\n- '@type': "
             "type.googleapis.com/google.rpc.ErrorInfo\n  reason: SERVICE_DISABLED" % (PROJECT_NUMBER, PROJECT_NUMBER))
    if cmd[2] == "list":
        assert opt("--location") == "all", line
        for key in sorted(st["repositories"]):
            loc, name = key.split("/")
            print("projects/%s/locations/%s/repositories/%s" % (PROJECT, loc, name))
        sys.exit(0)
    assert cmd[2] == "delete" and "--quiet" in argv, line
    key = "%s/%s" % (opt("--location"), pos[0])
    if key not in st["repositories"]:
        fail("NOT_FOUND: Requested entity was not found.")
    del st["repositories"][key]
    save()
    sys.exit(0)

# The project's number.
if cmd == ["projects", "describe"]:
    if pos[0] != PROJECT:
        fail("Project [%s] not found" % pos[0])
    show([{"projectId": PROJECT, "projectNumber": PROJECT_NUMBER}])
    sys.exit(0)

# Cloud Storage. bucket_projects: the numbers of the projects that buckets
# belong to, if not this one. As gcloud, the describe shows the API's
# projectNumber only with --raw.
bucket_of = lambda url: url[len("gs://"):].split("/", 1)[0]
if cmd == ["storage", "buckets", "describe"]:
    b = bucket_of(pos[0])
    if b not in st["buckets"]:
        if os.environ.get("STUB_404") == "old":
            fail("HTTPError 404: The specified bucket does not exist.")
        fail("gs://%s not found: 404." % b)
    o = {"name": b}
    if "--raw" in argv:
        o["projectNumber"] = st.get("bucket_projects", {}).get(b, PROJECT_NUMBER)
    show([o])
    sys.exit(0)
if cmd == ["storage", "ls"]:
    b = bucket_of(pos[0])
    if b not in st["buckets"]:
        fail("gs://%s not found: 404." % b)
    prefix = pos[0][len("gs://" + b + "/"):]
    objs = [o for o in st["buckets"][b] if o.startswith(prefix)]
    if not objs:
        fail("One or more URLs matched no objects.")
    for o in objs:
        print("gs://%s/%s" % (b, o))
    sys.exit(0)
if cmd == ["storage", "rm"]:
    b = bucket_of(pos[0])
    if b not in st["buckets"]:
        fail("gs://%s not found: 404." % b)
    if "--recursive" in argv and pos[0] == "gs://" + b:
        del st["buckets"][b]
    else:
        o = pos[0][len("gs://" + b + "/"):]
        if o not in st["buckets"][b]:
            fail("One or more URLs matched no objects.")
        st["buckets"][b].remove(o)
    save()
    sys.exit(0)
sys.stderr.write("stub: unexpected call: %s\n" % line)
sys.exit(2)
EOF
chmod 0755 "$tmp/gcloud"

cat >"$tmp/fixture.json" <<'EOF'
{
 "instances": {
  "vos-private-gw-20261012-1000": {"zone": "us-central1-a", "cc": "SEV_SNP", "labels": {"owner": "vopenshell"},
   "subnet": "us-central1/vos-us-central1", "disks": [
    {"name": "vos-private-gw-20261012-1000", "boot": true, "autoDelete": true},
    {"name": "vos-data-20261012-1000", "boot": false, "autoDelete": false},
    {"name": "production-data", "boot": false, "autoDelete": false},
    {"name": "prod-scratch", "boot": false, "autoDelete": true},
    {"name": "shared-ro", "boot": false, "autoDelete": false},
    {"name": "vos-shared-20261012-1000", "boot": false, "autoDelete": false}]},
  "vos-test-private-20261012-1100": {"zone": "us-central1-a", "cc": "SEV_SNP", "labels": {"owner": "vopenshell"},
   "subnet": "us-central1/vos-us-central1", "disks": [
    {"name": "vos-test-private-20261012-1100", "boot": true, "autoDelete": false}]},
  "vos-private-tdx-gw-20261012-1200": {"zone": "us-central1-a", "cc": "TDX", "labels": {"owner": "vopenshell"},
   "subnet": "us-central1/vos-us-central1", "disks": [
    {"name": "vos-private-tdx-gw-20261012-1200", "boot": true, "autoDelete": true}]},
  "vos-helper-20261012-1300": {"zone": "us-central1-b", "cc": "", "subnet": "us-central1/vos-us-central1", "disks": [
    {"name": "helper-boot", "boot": true, "autoDelete": true}]},
  "alb-controlplane": {"zone": "us-central1-a", "cc": "SEV_SNP", "subnet": "us-central1/default", "disks": [
    {"name": "alb-controlplane", "boot": true, "autoDelete": true},
    {"name": "shared-ro", "boot": false, "autoDelete": false},
    {"name": "vos-shared-20261012-1000", "boot": false, "autoDelete": false}]}
 },
 "disks": {
  "vos-private-gw-20261012-1000": {"zone": "us-central1-a", "image": "vos-snp-prod-aaaaaaaaaaaa"},
  "vos-data-20261012-1000": {"zone": "us-central1-a", "labels": {"owner": "vopenshell"}},
  "production-data": {"zone": "us-central1-a"},
  "prod-scratch": {"zone": "us-central1-a"},
  "shared-ro": {"zone": "us-central1-a"},
  "vos-shared-20261012-1000": {"zone": "us-central1-a", "labels": {"owner": "vopenshell"}},
  "vos-test-private-20261012-1100": {"zone": "us-central1-a", "image": "vos-snp-prod-aaaaaaaaaaaa"},
  "vos-private-tdx-gw-20261012-1200": {"zone": "us-central1-a", "image": "vos-tdx-prod-bbbbbbbbbbbb"},
  "helper-boot": {"zone": "us-central1-b", "image": "debian-12-bookworm"},
  "alb-controlplane": {"zone": "us-central1-a", "image": "debian-12-bookworm"},
  "vos-orphan-20261012-0900": {"zone": "us-central1-a", "image": "vos-snp-prod-aaaaaaaaaaaa"},
  "vos-orphan-tdx-20261012-0900": {"zone": "us-central1-c", "image": "vos-tdx-prod-bbbbbbbbbbbb"},
  "labelled-disk": {"zone": "us-central1-a", "labels": {"owner": "vopenshell"}}
 },
 "images": {
  "vos-snp-prod-aaaaaaaaaaaa": {"labels": {"owner": "vopenshell"}},
  "vos-tdx-prod-bbbbbbbbbbbb": {"labels": {"owner": "vopenshell"}},
  "vos-snp-prod-cccccccccccc": {"labels": {"owner": "vopenshell"}, "deprecated": "DEPRECATED"},
  "vos-snp-debug-dddddddddddd": {"deprecated": "OBSOLETE"},
  "debian-custom": {},
  "labelled-image": {"labels": {"owner": "vopenshell"}}
 },
 "networks": {"vos-vpc": {}, "vos-other-vpc": {}, "default": {}},
 "subnets": {
  "us-central1/vos-us-central1": {"network": "vos-vpc"},
  "europe-west4/vos-eu": {"network": "vos-vpc"},
  "us-central1/vos-other-sub": {"network": "vos-other-vpc"},
  "us-central1/default": {"network": "default"}
 },
 "firewalls": {
  "vos-allow-443": {"network": "vos-vpc"},
  "vos-other-https": {"network": "vos-other-vpc"},
  "default-allow-ssh": {"network": "default"}
 },
 "addresses": {"us-central1/vos-addr-20261012": {"labels": {"owner": "vopenshell"}, "subnet": "us-central1/vos-us-central1"},
  "us-central1/prod-ip": {}, "global/vos-lb-ip-20261012": {"labels": {"owner": "vopenshell"}}, "global/prod-lb-ip": {}},
 "repositories": {"us-central1/vos-test-20261012-1100": {}, "us-central1/vos-test-tdx-20261012-1200": {},
  "europe-west4/vos-test-20261011-0900": {}, "us-central1/vos-images": {}, "us-central1/prod-docker": {}},
 "buckets": {"vos-artifacts-test-fixture": [
  "images/vos-snp-prod-aaaaaaaaaaaa.tar.gz", "images/vos-tdx-prod-bbbbbbbbbbbb.tar.gz"]}
}
EOF

export VOS_GCLOUD="$tmp/gcloud" STUB_LOG="$tmp/stub.log" STUB_STATE="$tmp/state.json" GUARD_LOG="$tmp/guard.log"
export PATH="$tmp/guard:$PATH" CLOUDSDK_CONFIG="$tmp/cloudsdk"

fails=0
# report <ok|FAIL> <description>
report() {
	echo "$1   $2"
	[[ "$1" == ok ]] || fails=$((fails + 1))
}
# check <description> <command...>: ok if the command succeeds.
check() {
	local what="$1"
	shift
	if "$@"; then report ok "$what"; else report FAIL "$what"; fi
}

# fresh [JQ]: the fixture, changed by the jq program JQ.
fresh() {
	jq "${1:-.}" "$tmp/fixture.json" >"$STUB_STATE"
}
# run [VAR=VALUE...] [ARGS...]: runs cleanup.sh on the current state with
# only those settings; sets rc, out (its output) and calls (the deletions
# gcloud was asked to make). Notes a call that read data from stdin.
stdin_reads=0 runs=0
run() {
	local envs=()
	while [[ $# -gt 0 && "$1" == *=* ]]; do
		envs+=("$1")
		shift
	done
	: >"$STUB_LOG"
	rc=0
	out="$(env -u VOS_PLATFORM -u VOS_BUCKET -u VOS_NETWORK -u VOS_SUBNET -u VOS_FIREWALL -u VOS_REGION \
		-u STUB_FAIL -u STUB_FAIL_KIND -u STUB_PARTIAL -u STUB_404 -u STUB_GONE -u STUB_IGNORE_FILTER -u STUB_AR_DISABLED \
		VOS_GCP_PROJECT=test-fixture "${envs[@]}" \
		timeout 120 bash "$cleanup" "$@" </dev/null 2>&1)" || rc=$?
	calls="$(grep -E '^(compute .* delete |artifacts .* delete |storage rm )' "$STUB_LOG" || true)"
	runs=$((runs + 1))
	if grep -q '^  STDIN:' "$STUB_LOG"; then
		stdin_reads=$((stdin_reads + 1))
		printf '%s\n' "$out" "$(cat "$STUB_LOG")" | sed -e 's/^/    /'
	fi
}
# planned: the deletions the last (dry) run printed, as gcloud gets them.
planned() {
	sed -n "s#^\[dry-run\] ${VOS_GCLOUD} ##p" <<<"$out"
}
summary() {
	grep -E '^==> [0-9]+ resource\(s\)' <<<"$out" | sed -E 's/ (would be|were) deleted$//'
}
# same_as_dry_run [VAR=VALUE...] [ARGS...]: the dry run on a copy of the
# state changes nothing; --yes on the same state makes exactly the printed
# deletions, in that order, and reports the same summary. Leaves the --yes
# run's results.
same_as_dry_run() {
	local what="$*" before plan dry_summary
	[[ -n "$what" ]] || what="(defaults)"
	before="$(cat "$STUB_STATE")"
	run "$@"
	plan="$(planned)"
	dry_summary="$(summary)"
	if [[ "$rc" == 0 && -z "$calls" && "$(cat "$STUB_STATE")" == "$before" && -n "$plan" ]]; then
		report ok "${what}: the dry run changes nothing and plans $(wc -l <<<"$plan") deletion(s)"
	else
		report FAIL "${what}: the dry run changes nothing (exit ${rc}, calls: ${calls:-none})"
		printf '%s\n' "$out" | sed -e 's/^/    /'
	fi
	run "$@" --yes
	if [[ "$rc" == 0 && "$calls" == "$plan" && "$(summary)" == "$dry_summary" ]] &&
		grep -qE "^==> $(wc -l <<<"$plan") resource" <<<"$dry_summary"; then
		report ok "${what}: --yes makes exactly the deletions the dry run printed, in order (${dry_summary#==> })"
	else
		report FAIL "${what}: --yes makes exactly the deletions the dry run printed (exit ${rc})"
		diff <(printf '%s\n' "$plan") <(printf '%s\n' "$calls") | sed -e 's/^/    /' || true
		printf '%s\n' "$out" | sed -e 's/^/    /'
	fi
}
names() { # KIND: the names left in the state, sorted, space-separated
	jq -r --arg k "$1" '.[$k] | if type == "object" then keys else . end | join(" ")' "$STUB_STATE"
}

echo "==> 1. both platforms, defaults: each attached disk's fate, exactly the dry run's deletions"
fresh
run
for line in \
	"instance vos-private-gw-20261012-1000: boot disk vos-private-gw-20261012-1000 is deleted with it (auto-delete)" \
	"instance vos-private-gw-20261012-1000: disk vos-data-20261012-1000 is detached, and deleted below if no other instance uses it" \
	"instance vos-private-gw-20261012-1000: disk production-data is detached and kept (not a vos-* name)" \
	"instance vos-private-gw-20261012-1000: disk prod-scratch is detached and kept (not a vos-* name)" \
	"instance vos-private-gw-20261012-1000: disk shared-ro is detached and kept (not a vos-* name)" \
	"instance vos-private-gw-20261012-1000: disk vos-shared-20261012-1000 is detached, and deleted below if no other instance uses it" \
	"instance vos-test-private-20261012-1100: boot disk vos-test-private-20261012-1100 is detached, and deleted below if no other instance uses it" \
	"instance vos-helper-20261012-1300: boot disk helper-boot is detached and kept (not a vos-* name)"; do
	check "the dry run says: ${line}" grep -qF "==> ${line}" <<<"$out"
done
check "no instance is deleted with --delete-disks, each with --keep-disks" \
	bash -c '! grep -q -- "--delete-disks" <<<"$1" && [[ "$(grep -c "instances delete" <<<"$1")" == 4 &&
		"$(grep "instances delete" <<<"$1" | grep -c -- "--keep-disks=")" == 4 ]]' _ "$(planned)"
check "the dry run does not plan to delete vos-shared-20261012-1000, which alb-controlplane (kept) also uses" \
	bash -c '! grep -q "disks delete vos-shared-" <<<"$1"' _ "$(planned)"
fresh
same_as_dry_run
check "afterwards: the instance alb-controlplane is left" [ "$(names instances)" == "alb-controlplane" ]
check "afterwards: every disk of another name is left (production-data, prod-scratch with auto-delete, shared-ro, helper-boot) and the labelled labelled-disk; every vos-* disk is gone except vos-shared-20261012-1000, which alb-controlplane still uses" \
	[ "$(names disks)" == "alb-controlplane helper-boot labelled-disk prod-scratch production-data shared-ro vos-shared-20261012-1000" ]
check "--yes made no deletion of vos-shared-20261012-1000" bash -c '! grep -q "disks delete vos-shared-" <<<"$1"' _ "$calls"
check "the vos-* boot disk that was not set to auto-delete is deleted by name after its instance" \
	grep -qx 'compute disks delete vos-test-private-20261012-1100 --zone us-central1-a --project test-fixture --quiet' <<<"$calls"
check "afterwards: images debian-custom and labelled-image are left, with a warning for the labelled one" \
	bash -c '[[ "$1" == "debian-custom labelled-image" ]] && grep -q "skipping labelled-image: labelled owner=vopenshell but not named vos-\*" <<<"$2"' _ "$(names images)" "$out"
check "afterwards: network vos-vpc is gone with both its subnets and its rule; vos-other-vpc, its subnet and rule are untouched" \
	bash -c '[[ "$1" == "default vos-other-vpc" && "$2" == "us-central1/default us-central1/vos-other-sub" && "$3" == "default-allow-ssh vos-other-https" ]]' \
	_ "$(names networks)" "$(names subnets)" "$(names firewalls)"
check "the address vos-addr-20261012, in the subnet vos-us-central1, is deleted before that subnet" \
	bash -c '[[ "$(grep -E "^compute (addresses delete vos-addr-|networks subnets delete vos-us-central1 )" <<<"$1" | cut -d " " -f 2 | tr "\n" " ")" == "addresses networks " ]]' _ "$calls"
check "afterwards: the addresses prod-ip and prod-lb-ip (global) and the bucket are left, the staging objects are gone" \
	bash -c '[[ "$1" == "global/prod-lb-ip us-central1/prod-ip" && "$(jq -c .buckets "$2")" == "{\"vos-artifacts-test-fixture\":[]}" ]]' _ "$(names addresses)" "$STUB_STATE"
check "the deprecated images vos-snp-prod-cccccccccccc (DEPRECATED) and vos-snp-debug-dddddddddddd (OBSOLETE), which a listing hides by default, are deleted" \
	bash -c 'grep -qx "compute images delete vos-snp-prod-cccccccccccc --project test-fixture --quiet" <<<"$1" &&
		grep -qx "compute images delete vos-snp-debug-dddddddddddd --project test-fixture --quiet" <<<"$1"' _ "$calls"
check "the global address vos-lb-ip-20261012 is deleted with --global" \
	grep -qx 'compute addresses delete vos-lb-ip-20261012 --global --project test-fixture --quiet' <<<"$calls"
check "the three test runs' repositories are deleted by name and location, after the images; vos-images and prod-docker are left" \
	bash -c '[[ "$(grep "^artifacts " <<<"$1")" == "$(printf "%s\n" \
		"artifacts repositories delete vos-test-20261011-0900 --location europe-west4 --project test-fixture --quiet" \
		"artifacts repositories delete vos-test-20261012-1100 --location us-central1 --project test-fixture --quiet" \
		"artifacts repositories delete vos-test-tdx-20261012-1200 --location us-central1 --project test-fixture --quiet")" &&
		"$2" == "us-central1/prod-docker us-central1/vos-images" ]] &&
		(($(grep -n "^artifacts " <<<"$1" | head -n1 | cut -d: -f1) > $(grep -n "^compute images delete " <<<"$1" | tail -n1 | cut -d: -f1)))' \
	_ "$calls" "$(names repositories)"

echo "==> 2. one platform: --platform gcp-snp --name-contains 20261012-1100, then --platform gcp-tdx"
fresh
same_as_dry_run --platform gcp-snp --name-contains 20261012-1100
check "only vos-test-private-20261012-1100, its boot disk (by name) and its run's repository are deleted" [ "$calls" == "$(printf '%s\n' \
	'compute instances delete vos-test-private-20261012-1100 --zone us-central1-a --project test-fixture --quiet --keep-disks=data' \
	'compute disks delete vos-test-private-20261012-1100 --zone us-central1-a --project test-fixture --quiet' \
	'artifacts repositories delete vos-test-20261012-1100 --location us-central1 --project test-fixture --quiet')" ]
# A vos-tdx disk attached to the TDX instance and to an SEV-SNP instance,
# which --platform gcp-tdx keeps.
fresh '.disks["vos-tdx-shared-20261012-1200"] = {zone: "us-central1-a", image: "vos-tdx-prod-bbbbbbbbbbbb"}
	| (.instances["vos-private-tdx-gw-20261012-1200"], .instances["vos-private-gw-20261012-1000"]).disks
		+= [{name: "vos-tdx-shared-20261012-1200", boot: false, autoDelete: false}]'
same_as_dry_run --platform gcp-tdx
check "only the TDX instance (its boot disk with it), the unattached vos-tdx disk, the vos-tdx image, the gcp-tdx run's repository and the image's staging object are deleted" \
	[ "$calls" == "$(printf '%s\n' \
		'compute instances delete vos-private-tdx-gw-20261012-1200 --zone us-central1-a --project test-fixture --quiet --keep-disks=data' \
		'compute disks delete vos-orphan-tdx-20261012-0900 --zone us-central1-c --project test-fixture --quiet' \
		'compute images delete vos-tdx-prod-bbbbbbbbbbbb --project test-fixture --quiet' \
		'artifacts repositories delete vos-test-tdx-20261012-1200 --location us-central1 --project test-fixture --quiet' \
		'storage rm gs://vos-artifacts-test-fixture/images/vos-tdx-prod-bbbbbbbbbbbb.tar.gz')" ]
check "the TDX boot disk went with its instance" bash -c '! jq -e ".disks[\"vos-private-tdx-gw-20261012-1200\"]" "$1" >/dev/null' _ "$STUB_STATE"
check "vos-tdx-shared-20261012-1200, which the SEV-SNP instance still uses, is detached and kept" \
	bash -c '[[ "$1" == *"==> instance vos-private-tdx-gw-20261012-1200: disk vos-tdx-shared-20261012-1200 is detached, and deleted below if no other instance uses it and it is made from a vos-tdx-* image"* ]] &&
		jq -e ".disks[\"vos-tdx-shared-20261012-1200\"]" "$2" >/dev/null' _ "$out" "$STUB_STATE"

echo "==> 3. one network: VOS_NETWORK=vos-other-vpc; a rule of another name keeps the network"
fresh
same_as_dry_run VOS_NETWORK=vos-other-vpc --keep-images
check "vos-other-vpc goes with its subnet and rule; vos-vpc, its subnets and rule stay" \
	bash -c '[[ "$1" == "default vos-vpc" && "$2" == "europe-west4/vos-eu us-central1/default us-central1/vos-us-central1" && "$3" == "default-allow-ssh vos-allow-443" ]]' \
	_ "$(names networks)" "$(names subnets)" "$(names firewalls)"
fresh '.firewalls["ssh-debug"] = {"network": "vos-vpc"}'
same_as_dry_run --keep-images
check "with the rule ssh-debug on it, vos-vpc is kept with a warning, and its vos-* subnets and rule are deleted" \
	bash -c '[[ "$1" == *"warning: keeping network vos-vpc: firewall rule ssh-debug stay(s) on it"* &&
		"$2" == "default vos-other-vpc vos-vpc" && "$3" == "default-allow-ssh ssh-debug vos-other-https" ]]' \
	_ "$out" "$(names networks)" "$(names firewalls)"
fresh
same_as_dry_run STUB_IGNORE_FILTER=firewall-rules,subnets --keep-images
check "listings that return every network's rules and subnets: those of other networks are skipped with a warning and left" \
	bash -c '[[ "$1" == *"warning: skipping firewall rule vos-other-https: on network '"'"'vos-other-vpc'"'"', not vos-vpc"* &&
		"$1" == *"warning: skipping subnet vos-other-sub: on network '"'"'vos-other-vpc'"'"', not vos-vpc"* &&
		"$2" == "default-allow-ssh vos-other-https" && "$3" == "us-central1/default us-central1/vos-other-sub" ]]' \
	_ "$out" "$(names firewalls)" "$(names subnets)"
for mode in "" --yes; do
	run VOS_NETWORK=default $mode
	check "VOS_NETWORK=default, ${mode:-dry run}: refused before any gcloud call" \
		bash -c '[[ "$1" == 1 && "$2" == *"refusing '"'"'default'"'"': vopenshell resources must be named vos-*"* && ! -s "$3" ]]' \
		_ "$rc" "$out" "$STUB_LOG"
done

echo "==> 4. a read that fails stops the script before anything is deleted"
fresh
for mode in "" --yes; do
	run STUB_FAIL='*' $mode
	check "every call fails (an expired login), ${mode:-dry run}: exit 1, gcloud's error shown, nothing deleted" \
		bash -c '[[ "$1" == 1 && -z "$2" && "$3" == *"ERROR: (gcloud.compute.instances.list)"* &&
			"$3" == *"could not read the instances of project test-fixture"*"stopped before deleting anything"* ]]' _ "$rc" "$calls" "$out"
done
for f in "compute instances list|instances" \
	"compute instances describe vos-test-private|instance vos-test-private-20261012-1100" \
	"compute disks list|disks" "compute images list|images" "compute firewall-rules list|firewall rules" \
	"compute networks subnets list|subnets" "compute networks list|networks" "compute addresses list|addresses" \
	"storage buckets describe|bucket gs://vos-artifacts-test-fixture" \
	"storage ls|staging objects in gs://vos-artifacts-test-fixture/images/" \
	"artifacts repositories list|Artifact Registry repositories"; do
	run STUB_FAIL="${f%%|*}" --yes
	check "${f%%|*} fails (permission denied), --yes: exit 1, gcloud's error shown, 'could not read the ${f#*|}', nothing deleted" \
		bash -c '[[ "$1" == 1 && -z "$2" && "$3" == *"could not read the $4 of project"* && "${3,,}" == *"permission"* ]]' \
		_ "$rc" "$calls" "$out" "${f#*|}"
done
run STUB_FAIL="compute instances describe vos-test-private" STUB_FAIL_KIND=project --yes
check "an instance describe that fails because the project is not found: exit 1, not taken for a deleted instance, nothing deleted" \
	bash -c '[[ "$1" == 1 && -z "$2" && "$3" == *"The resource '"'"'projects/test-fixture'"'"' was not found"* &&
		"$3" == *"could not read the instance vos-test-private-20261012-1100 of project"* ]]' _ "$rc" "$calls" "$out"
run STUB_FAIL="storage buckets describe" --bucket --yes
check "with --bucket, a bucket that cannot be read (403, 'or it may not exist'): exit 1, nothing deleted" \
	bash -c '[[ "$1" == 1 && -z "$2" && "$3" == *"could not read the bucket"* ]]' _ "$rc" "$calls" "$out"
run STUB_PARTIAL="compute instances list" --yes
check "an instance listing that misses a zone: exit 1, nothing deleted (CLOUDSDK_COMPUTE_ALLOW_PARTIAL_ERROR=false)" \
	bash -c '[[ "$1" == 1 && -z "$2" && "$3" == *"could not read the instances"* ]]' _ "$rc" "$calls" "$out"
run STUB_FAIL="$(printf '%s\n' "compute firewall-rules list" "compute networks subnets list" "compute networks list" "compute addresses list")" \
	--platform gcp-snp --yes
check "--platform gcp-snp does not read the shared firewall rules, subnets, networks or addresses (they fail here): exit 0" \
	bash -c '[[ "$1" == 0 ]] && ! grep -qE "^compute (firewall-rules|networks|addresses) " "$2"' _ "$rc" "$STUB_LOG"

echo "==> 5. absent bucket, empty prefix, --bucket"
fresh 'del(.buckets["vos-artifacts-test-fixture"])'
run --yes
check "no bucket (gs://B not found: 404.): exit 0, said" bash -c '[[ "$1" == 0 && "$2" == *"bucket gs://vos-artifacts-test-fixture does not exist"* ]]' _ "$rc" "$out"
fresh 'del(.buckets["vos-artifacts-test-fixture"])'
run STUB_404=old --yes
check "no bucket (HTTPError 404, older gcloud): exit 0" [ "$rc" == 0 ]
fresh '.buckets["vos-artifacts-test-fixture"] = []'
run --yes
check "an empty images/ prefix (One or more URLs matched no objects.): exit 0, no storage rm" \
	bash -c '[[ "$1" == 0 ]] && ! grep -q "^storage rm" <<<"$2"' _ "$rc" "$calls"
fresh
same_as_dry_run --bucket --keep-images
check "--bucket deletes the bucket with its objects, and the summary counts it" \
	bash -c '[[ "$(jq -c .buckets "$1")" == "{}" && "$2" == *"storage rm --recursive gs://vos-artifacts-test-fixture"* ]]' _ "$STUB_STATE" "$calls"

echo "==> 6. a deletion that fails"
fresh
run STUB_FAIL="compute images delete" --yes
check "an image deletion fails: exit non-zero, and the script lists what it deleted before" \
	bash -c '[[ "$1" != 0 && "$2" == *"stopped by the error above after deleting 8 resource(s): instance vos-helper-20261012-1300, "*", disk vos-test-private-20261012-1100"* ]]' _ "$rc" "$out"

echo "==> 7. an instance that is gone before its description; a local SSD"
fresh
run STUB_GONE=vos-test-private-20261012-1100 --yes
check "an instance that another run deletes after the listing: said, skipped, and its unused vos-* boot disk deleted by name" \
	bash -c '[[ "$1" == 0 && "$2" == *"==> instance vos-test-private-20261012-1100 is already gone"* ]] &&
		! grep -q "^compute instances delete vos-test-private-" <<<"$3" &&
		grep -q "^compute disks delete vos-test-private-20261012-1100 " <<<"$3"' _ "$rc" "$out" "$calls"
fresh '.instances["vos-private-gw-20261012-1000"].disks += [{name: "local-ssd-0", boot: false, autoDelete: true, type: "SCRATCH"}]'
run
check "a local SSD: a warning that GCE may refuse --keep-disks for it, and no disk line for it" \
	bash -c '[[ "$1" == 0 && "$2" == *"warning: instance vos-private-gw-20261012-1000: local SSD local-ssd-0 ends with it, but vopenshell creates none"* &&
		"$2" != *"disk local-ssd-0 is"* ]]' _ "$rc" "$out"

echo "==> 8. a bucket of another project"
fresh '.bucket_projects = {"vos-artifacts-test-fixture": "999999999999"}'
before="$(cat "$STUB_STATE")"
for args in "" --yes "--bucket --yes" "--platform gcp-snp --yes"; do
	# shellcheck disable=SC2086 # the arguments are split on purpose
	run $args
	check "VOS_BUCKET names a bucket of another project, ${args:-dry run}: exit 1, refused before anything is deleted" \
		bash -c '[[ "$1" == 1 && -z "$2" && "$5" == "$6" &&
			"$3" == *"error: gs://vos-artifacts-test-fixture belongs to the project numbered 999999999999, not to test-fixture (number 123456789012)"* &&
			"$3" == *"refusing gs://vos-artifacts-test-fixture, a bucket of another project (above); stopped before deleting anything"* ]] &&
			! grep -q "^storage ls" "$4"' _ "$rc" "$calls" "$out" "$STUB_LOG" "$before" "$(cat "$STUB_STATE")"
done
fresh
run STUB_FAIL="projects describe" --yes
check "the project's number cannot be read: exit 1, gcloud's error shown, nothing deleted" \
	bash -c '[[ "$1" == 1 && -z "$2" && "$3" == *"does not have permission to access projects instance"* &&
		"$3" == *"could not read the number of project test-fixture, to check that gs://vos-artifacts-test-fixture belongs to it"* ]]' \
	_ "$rc" "$calls" "$out"
fresh '.bucket_projects = {"vos-artifacts-test-fixture": ""}'
before="$(cat "$STUB_STATE")"
for args in "" "--bucket --yes"; do
	# shellcheck disable=SC2086 # the arguments are split on purpose
	run $args
	check "the bucket describe shows no project number, ${args:-dry run}: exit 1, refused before anything is deleted" \
		bash -c '[[ "$1" == 1 && -z "$2" && "$5" == "$6" &&
			"$3" == *"error: gcloud gave no project number for gs://vos-artifacts-test-fixture"* &&
			"$3" == *"could not read the bucket gs://vos-artifacts-test-fixture of project test-fixture (gcloud said why, above); stopped before deleting anything"* ]] &&
			! grep -q "^storage ls" "$4"' _ "$rc" "$calls" "$out" "$STUB_LOG" "$before" "$(cat "$STUB_STATE")"
done

echo "==> 9. a project without the Artifact Registry API"
fresh
same_as_dry_run STUB_AR_DISABLED=1 --keep-images
check "the API not enabled: said, no repository deleted, the rest as without it" \
	bash -c '[[ "$1" == *"==> the Artifact Registry API is not enabled in project test-fixture: no repositories"* ]] &&
		! grep -q "^artifacts .* delete " <<<"$2" && grep -q "^compute instances delete vos-test-private-20261012-1100 " <<<"$2"' \
	_ "$out" "$calls"
fresh
run STUB_FAIL="artifacts repositories list" --keep-images --yes
check "the repositories cannot be listed (permission denied): exit 1 before anything is deleted, naming --keep-repositories" \
	bash -c '[[ "$1" == 1 && -z "$2" && "$3" == *"stopped before deleting anything (--keep-repositories leaves them out)"* ]]' \
	_ "$rc" "$calls" "$out"
run STUB_FAIL="artifacts repositories list" --keep-images --keep-repositories --yes
check "  ... with --keep-repositories: no repository listed or deleted, the VMs and the rest deleted (exit 0)" \
	bash -c '[[ "$1" == 0 ]] && ! grep -q "^artifacts " "$3" && grep -q "^compute instances delete vos-test-private-20261012-1100 " <<<"$2"' \
	_ "$rc" "$calls" "$STUB_LOG"

check "no gcloud call read data from its standard input (${runs} runs)" [ "$stdin_reads" == 0 ]
check "the real gcloud (first in PATH) was never called" [ ! -e "$GUARD_LOG" ]

if ((fails)); then
	echo "error: ${fails} check(s) failed" >&2
	exit 1
fi
echo "==> cleanup.sh checks passed"
