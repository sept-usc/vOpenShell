#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""One image index naming two linux/amd64 manifests, for hostile-image tests only.

  index_two_manifests.py FIRST.tar SECOND.tar DST.tar

Takes the linux/amd64 image manifest of each OCI-layout `docker save` tar and
writes DST, an OCI layout whose one image is an index naming both, in that order,
under the name vopenshell/e2e-two-manifests:test. The two manifests have the same
platform, so an index digest alone does not say which one Docker runs. Prints the
image's ID. Standard library only.
"""

import hashlib
import io
import json
import sys
import tarfile

INDEX = "application/vnd.oci.image.index.v1+json"


def amd64_manifest(t):
    read = lambda d: t.extractfile("blobs/sha256/" + d.split(":", 1)[1]).read()
    [top] = json.loads(t.extractfile("index.json").read())["manifests"]
    doc = json.loads(read(top["digest"]))
    if "manifests" in doc:
        [top] = [m for m in doc["manifests"] if m.get("platform", {}).get("architecture") == "amd64"]
    return dict(top)


def main():
    first, second, dst = sys.argv[1:]
    entries, blobs = [], {}
    for path in (first, second):
        with tarfile.open(path) as t:
            entry = amd64_manifest(t)
            entry["platform"] = {"architecture": "amd64", "os": "linux"}
            entry.pop("annotations", None)
            entries.append(entry)
            manifest = json.loads(t.extractfile("blobs/sha256/" + entry["digest"].split(":", 1)[1]).read())
            for d in [entry, manifest["config"], *manifest["layers"]]:
                name = "blobs/sha256/" + d["digest"].split(":", 1)[1]
                blobs[name] = t.extractfile(name).read()
    index = json.dumps({"schemaVersion": 2, "mediaType": INDEX, "manifests": entries}).encode()
    digest = hashlib.sha256(index).hexdigest()
    blobs["blobs/sha256/" + digest] = index
    top = json.dumps({"schemaVersion": 2, "manifests": [{
        "mediaType": INDEX, "digest": "sha256:" + digest, "size": len(index),
        "annotations": {"io.containerd.image.name": "docker.io/vopenshell/e2e-two-manifests:test",
                        "org.opencontainers.image.ref.name": "test"}}]}).encode()
    with tarfile.open(dst, "w") as out:
        for name, data in [("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("index.json", top), *blobs.items()]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            out.addfile(info, io.BytesIO(data))
    print("sha256:" + digest)


if __name__ == "__main__":
    main()
