#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A docker-load tar whose one gzip layer expands to N GiB of zeros, for tests only.

  gzip_bomb_tar.py DST N

The image is named docker.io/vopenshell/e2e-bomb:test. Standard library only.
"""

import hashlib
import io
import json
import sys
import tarfile
import zlib
out, gib = sys.argv[1], int(sys.argv[2])
CH = 1 << 20
total = gib << 30
h_raw = hashlib.sha256()
comp = zlib.compressobj(1, zlib.DEFLATED, 31)
gz = io.BytesIO()
hdr = tarfile.TarInfo("zeros"); hdr.size = total; hdr.mode = 0o644
head = hdr.tobuf(tarfile.PAX_FORMAT)
def feed(b):
    h_raw.update(b); gz.write(comp.compress(b))
feed(head)
z = b"\0" * CH
for _ in range(total // CH):
    feed(z)
feed(b"\0" * (512 * 2 + (-total % 512)))
gz.write(comp.flush())
layer = gz.getvalue(); diff = "sha256:" + h_raw.hexdigest(); ld = hashlib.sha256(layer).hexdigest()
cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": {"User": "1500:1500"},
                  "rootfs": {"type": "layers", "diff_ids": [diff]}}).encode()
cd = hashlib.sha256(cfg).hexdigest()
man = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:" + cd, "size": len(cfg)},
    "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:" + ld, "size": len(layer)}]}).encode()
md = hashlib.sha256(man).hexdigest()
idx = json.dumps({"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
    "digest": "sha256:" + md, "size": len(man), "annotations": {"io.containerd.image.name": "docker.io/vopenshell/e2e-bomb:test"}}]}).encode()
with tarfile.open(out, "w") as t:
    for name, data in [("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("index.json", idx),
                       (f"blobs/sha256/{md}", man), (f"blobs/sha256/{cd}", cfg), (f"blobs/sha256/{ld}", layer)]:
        i = tarfile.TarInfo(name); i.size = len(data); t.addfile(i, io.BytesIO(data))
print(out, "tar bytes", len(layer), "expands to", total)
