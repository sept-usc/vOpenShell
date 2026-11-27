#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Adds a manifest the tar does not hold to its image, for negative tests only.

  add_absent_manifest.py SRC DST

Copies SRC, an OCI-layout `docker save` tar, to DST with every entry
unchanged and one image index added: it names a `linux/amd64` manifest
whose blob is not in the tar, then the image that index.json named, and
index.json names it instead (with the same annotations). `docker load` of
DST would skip the absent manifest, but Docker resolves an image's manifest
again for each container, so once another load put that manifest into the
content store Docker would run it in place of the image's own. The fault
tests upload such a tar: the controller refuses it before ADMIT, with
nothing recorded.

Standard library only.
"""

import hashlib
import io
import json
import sys
import tarfile

INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    src, dst = sys.argv[1:]
    absent = b"vopenshell test: a manifest that is not in the tar"
    with tarfile.open(src) as t, tarfile.open(dst, "w", format=tarfile.PAX_FORMAT) as out:
        members = t.getmembers()
        if not any(m.name == "oci-layout" for m in members):
            print(f"{src}: not an OCI-layout tar", file=sys.stderr)
            return 1
        for m in members:
            if m.name != "index.json":
                out.addfile(m, t.extractfile(m) if m.isfile() else None)
                continue
            j = json.loads(t.extractfile(m).read())
            [root] = j["manifests"]
            child = {k: root[k] for k in ("mediaType", "digest", "size", "platform") if k in root}
            index = json.dumps(
                {
                    "schemaVersion": 2,
                    "mediaType": INDEX,
                    "manifests": [
                        {
                            "mediaType": MANIFEST,
                            "digest": "sha256:" + hashlib.sha256(absent).hexdigest(),
                            "size": len(absent),
                            "platform": {"os": "linux", "architecture": "amd64"},
                        },
                        child,
                    ],
                }
            ).encode()
            digest = hashlib.sha256(index).hexdigest()
            blob = tarfile.TarInfo(f"blobs/sha256/{digest}")
            blob.size = len(index)
            blob.mode = 0o644
            out.addfile(blob, io.BytesIO(index))
            top = {"mediaType": INDEX, "digest": f"sha256:{digest}", "size": len(index)}
            if "annotations" in root:
                top["annotations"] = root["annotations"]
            j["manifests"] = [top]
            data = json.dumps(j).encode()
            m.size = len(data)
            out.addfile(m, io.BytesIO(data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
