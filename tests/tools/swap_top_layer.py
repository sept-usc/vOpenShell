#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Replaces the top layer of the one image of a tar and keeps its config,
for negative tests only.

  swap_top_layer.py SRC DST

Copies SRC, an OCI-layout `docker save` tar of one image, to DST with the
image's top layer replaced by a gzip layer holding one file,
`vos-swapped-layer`, and the image's config left as it was: its rootfs diff
IDs still name the old top layer. The manifest, index.json and
manifest.json are rewritten to name the new layer, and the image is named
vopenshell/e2e-swapped-layer:test, so that a load of DST moves no tag of
SRC's image. Docker picks an image's root filesystem by the chain ID of
the config's diff IDs: once SRC's layers are in Docker's store, a
container of DST's image runs SRC's files, and DST's layer is never
applied. The fault tests upload DST: the controller refuses it before
ADMIT, with nothing recorded or loaded.

A BuildKit image (index.json naming an index of the platform's manifest
and an attestation manifest) gets an index of the new manifest only; the
tar keeps only the blobs the new image refers to. Prints the new image's ID
as Docker's containerd image store gives it (the digest index.json names).
Standard library only.
"""

import gzip
import hashlib
import io
import json
import sys
import tarfile

NAME = "vopenshell/e2e-swapped-layer:test"

LAYER_GZIP = {
    "application/vnd.docker.distribution.manifest.v2+json": "application/vnd.docker.image.rootfs.diff.tar.gzip",
    "application/vnd.oci.image.manifest.v1+json": "application/vnd.oci.image.layer.v1.tar+gzip",
}


def blob(data):
    digest = hashlib.sha256(data).hexdigest()
    info = tarfile.TarInfo(f"blobs/sha256/{digest}")
    info.size = len(data)
    info.mode = 0o644
    return digest, info


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip().splitlines()[3].strip(), file=sys.stderr)
        return 2
    src, dst = sys.argv[1:]
    # The new top layer: one regular file.
    raw = io.BytesIO()
    content = b"vopenshell test: a layer the image config does not name\n"
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as lt:
        info = tarfile.TarInfo("vos-swapped-layer")
        info.size = len(content)
        info.mode = 0o644
        lt.addfile(info, io.BytesIO(content))
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode="wb", mtime=0) as g:
        g.write(raw.getvalue())
    layer_gz = gz.getvalue()

    with tarfile.open(src) as t:
        members = t.getmembers()
        names = {m.name for m in members}
        if "oci-layout" not in names or "index.json" not in names:
            print(f"{src}: not an OCI-layout tar", file=sys.stderr)
            return 1
        read = lambda digest: t.extractfile(f"blobs/sha256/{digest.split(':', 1)[1]}").read()
        index = json.loads(t.extractfile("index.json").read())
        [top] = index["manifests"]
        top_doc = json.loads(read(top["digest"]))
        nested = None
        if "manifests" in top_doc:
            # A BuildKit image: an index of the platform's manifest and an
            # attestation manifest. The new index names the new manifest
            # only (the attestation described the old one).
            nested = top_doc
            [child] = [m for m in nested["manifests"]
                       if m.get("platform", {}).get("os") == "linux"
                       and m.get("platform", {}).get("architecture") == "amd64"]
            manifest = json.loads(read(child["digest"]))
        else:
            child = top
            manifest = top_doc
        if not manifest.get("layers"):
            print(f"{src}: index.json does not lead to an image manifest with layers",
                  file=sys.stderr)
            return 1
        layer_digest, layer_info = blob(layer_gz)
        manifest["layers"][-1] = {
            "mediaType": LAYER_GZIP[manifest["mediaType"]],
            "digest": f"sha256:{layer_digest}",
            "size": len(layer_gz),
        }
        manifest_data = json.dumps(manifest, separators=(",", ":")).encode()
        manifest_digest, manifest_info = blob(manifest_data)
        new_blobs = [(layer_info, layer_gz), (manifest_info, manifest_data)]
        entry = dict(child)
        entry["digest"] = f"sha256:{manifest_digest}"
        entry["size"] = len(manifest_data)
        image_digest = manifest_digest
        if nested is not None:
            nested["manifests"] = [entry]
            nested_data = json.dumps(nested, separators=(",", ":")).encode()
            nested_digest, nested_info = blob(nested_data)
            new_blobs.append((nested_info, nested_data))
            top["digest"] = f"sha256:{nested_digest}"
            top["size"] = len(nested_data)
            image_digest = nested_digest
        else:
            top["digest"] = entry["digest"]
            top["size"] = entry["size"]
        if "annotations" in top:
            top["annotations"]["io.containerd.image.name"] = f"docker.io/{NAME}"
            top["annotations"]["org.opencontainers.image.ref.name"] = NAME.rsplit(":", 1)[1]
        index_data = json.dumps(index, separators=(",", ":")).encode()
        config_path = f"blobs/sha256/{manifest['config']['digest'].split(':', 1)[1]}"
        legacy = json.loads(t.extractfile("manifest.json").read())
        [old_entry] = legacy
        old_entry["Layers"][-1] = f"blobs/sha256/{layer_digest}"
        old_entry["RepoTags"] = [NAME]
        legacy_data = json.dumps(legacy, separators=(",", ":")).encode()
        # Only the blobs the new image refers to: its unchanged config and
        # its layers (the new one is written below).
        keep = {f"blobs/sha256/{l['digest'].split(':', 1)[1]}" for l in manifest["layers"]}
        keep.add(config_path)

        with tarfile.open(dst, "w", format=tarfile.PAX_FORMAT) as out:
            written = {info.name for info, _ in new_blobs}
            for m in members:
                if m.name in ("index.json", "manifest.json") or m.name in written:
                    continue
                if m.name.startswith("blobs/sha256/") and m.isfile() and m.name not in keep:
                    continue
                out.addfile(m, t.extractfile(m) if m.isfile() else None)
            for info, data in new_blobs:
                out.addfile(info, io.BytesIO(data))
            for name, data in (("index.json", index_data), ("manifest.json", legacy_data)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o644
                out.addfile(info, io.BytesIO(data))
    print(f"sha256:{image_digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
