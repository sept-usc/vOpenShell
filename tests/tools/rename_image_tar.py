#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Renames the one image of a `docker save` tar, for negative tests only.

  rename_image_tar.py SRC DST NAME:TAG

Copies SRC to DST with every blob unchanged and the image's name replaced
by NAME:TAG: in index.json (the `io.containerd.image.name` annotation of
its one image, with the name in full as Docker writes it, and
`org.opencontainers.image.ref.name`) and in manifest.json (`RepoTags` of
its one entry). `docker load` of DST then would move the tag NAME:TAG to
the image. The fault tests use it to upload an image named with a
protected tag (the pinned OpenShell supervisor's) or in the repository the
controller tags the loaded image into: the controller reads these names
from the tar and refuses the deployment before ADMIT, with nothing
recorded.

Referrer manifests in index.json (annotated io.containerd.manifest.subject)
are copied unchanged.

Standard library only.
"""

import io
import json
import sys
import tarfile


def full_name(ref):
    """`ref` as Docker names it in full: docker.io/ before a name without
    a registry, and library/ before an official image's."""
    first, sep, _ = ref.partition("/")
    if not sep or ("." not in first and ":" not in first and first != "localhost"):
        ref = "docker.io/" + ref
    domain, _, path = ref.partition("/")
    if domain == "docker.io" and "/" not in path:
        ref = f"docker.io/library/{path}"
    return ref


def main() -> int:
    if len(sys.argv) != 4 or ":" not in sys.argv[3]:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    src, dst, ref = sys.argv[1:]
    tag = ref.rsplit(":", 1)[1]
    seen = set()
    with tarfile.open(src) as t, tarfile.open(dst, "w", format=tarfile.PAX_FORMAT) as out:
        for m in t.getmembers():
            data = t.extractfile(m).read() if m.isfile() else None
            if m.name == "index.json":
                j = json.loads(data)
                # A referrer that names the image as its subject (an
                # attestation the image store keeps beside it) is not
                # an image of its own.
                [d] = [m for m in j["manifests"]
                       if "io.containerd.manifest.subject" not in (m.get("annotations") or {})]
                d["annotations"] = {
                    "io.containerd.image.name": full_name(ref),
                    "org.opencontainers.image.ref.name": tag,
                }
                data = json.dumps(j).encode()
                seen.add(m.name)
            elif m.name == "manifest.json":
                j = json.loads(data)
                [e] = j
                e["RepoTags"] = [ref]
                data = json.dumps(j).encode()
                seen.add(m.name)
            if data is None:
                out.addfile(m)
            else:
                m.size = len(data)
                out.addfile(m, io.BytesIO(data))
    if seen != {"index.json", "manifest.json"}:
        print(f"{src}: expected index.json and manifest.json, found {sorted(seen)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
