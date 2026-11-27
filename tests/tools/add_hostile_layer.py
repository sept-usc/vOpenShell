#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Adds a crafted layer to the one image of a tar, for hostile-image tests only.

  add_hostile_layer.py SRC DST SPEC.json

Copies SRC, an OCI-layout `docker save` tar of one image, to DST with one more
layer on top, built byte for byte from SPEC, and optionally a changed config.
It makes what a Dockerfile cannot: device nodes, file capabilities, names with
`..` or a leading slash, and links out of the layer. SPEC is a JSON object:

  entries: a list of {name, type, target, mode, uid, gid, major, minor, data
           or data_file, pax}. type is file, dir, symlink, hardlink, char or
           block. The name goes into the tar as it is written here. pax is a
           map of extended headers (for example
           SCHILY.xattr.security.capability); a value that starts with "b64:"
           is base64.
  config:  a map merged into the config's `config` section (Volumes, Labels,
           Env, User, Healthcheck...); null removes a key.

Prints the new image's ID as Docker's containerd image store gives it. The tar
is rewritten like add_symlink_layer.py rewrites it. Standard library only.
"""

import base64
import gzip
import hashlib
import io
import json
import sys
import tarfile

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
    if len(sys.argv) != 4:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    src, dst, spec_path = sys.argv[1:]
    with open(spec_path) as f:
        spec = json.load(f)
    types = {"file": tarfile.REGTYPE, "dir": tarfile.DIRTYPE, "symlink": tarfile.SYMTYPE,
             "hardlink": tarfile.LNKTYPE, "char": tarfile.CHRTYPE, "block": tarfile.BLKTYPE}
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as lt:
        for e in spec.get("entries", []):
            info = tarfile.TarInfo(e["name"])
            info.type = types[e.get("type", "file")]
            info.linkname = e.get("target", "")
            info.mode = e.get("mode", 0o755)
            info.uid = e.get("uid", 0)
            info.gid = e.get("gid", 0)
            info.devmajor = e.get("major", 0)
            info.devminor = e.get("minor", 0)
            info.pax_headers = {
                k: (base64.b64decode(v[4:]).decode("utf-8", "surrogateescape") if v.startswith("b64:") else v)
                for k, v in e.get("pax", {}).items()}
            if "data_file" in e:
                with open(e["data_file"], "rb") as f:
                    data = f.read()
            else:
                data = e.get("data", "").encode()
            info.size = len(data)
            lt.addfile(info, io.BytesIO(data) if data else None)
    layer = raw.getvalue()
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode="wb", mtime=0) as g:
        g.write(layer)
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
        if "layers" not in manifest:
            print(f"{src}: index.json does not lead to an image manifest", file=sys.stderr)
            return 1
        config = json.loads(read(manifest["config"]["digest"]))
        for k, v in spec.get("config", {}).items():
            if v is None:
                config["config"].pop(k, None)
            else:
                config["config"][k] = v
        config["rootfs"]["diff_ids"].append("sha256:" + hashlib.sha256(layer).hexdigest())
        config.setdefault("history", []).append(
            {"created_by": "vopenshell test: add_hostile_layer.py"})
        config_data = json.dumps(config, separators=(",", ":")).encode()
        config_digest, config_info = blob(config_data)
        layer_digest, layer_info = blob(layer_gz)
        manifest["config"]["digest"] = f"sha256:{config_digest}"
        manifest["config"]["size"] = len(config_data)
        manifest["layers"].append({
            "mediaType": LAYER_GZIP[manifest["mediaType"]],
            "digest": f"sha256:{layer_digest}",
            "size": len(layer_gz),
        })
        manifest_data = json.dumps(manifest, separators=(",", ":")).encode()
        manifest_digest, manifest_info = blob(manifest_data)
        new_blobs = [(config_info, config_data), (layer_info, layer_gz), (manifest_info, manifest_data)]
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
        index_data = json.dumps(index, separators=(",", ":")).encode()
        legacy = json.loads(t.extractfile("manifest.json").read())
        [old_entry] = legacy
        old_entry["Config"] = f"blobs/sha256/{config_digest}"
        old_entry["Layers"].append(f"blobs/sha256/{layer_digest}")
        legacy_data = json.dumps(legacy, separators=(",", ":")).encode()
        # Only the blobs the new image refers to.
        keep = {f"blobs/sha256/{l['digest'].split(':', 1)[1]}" for l in manifest["layers"]}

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
