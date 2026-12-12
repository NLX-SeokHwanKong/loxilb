"""Verify that a local OCI export contains the build digest and expected platform."""

import hashlib
import json
import re
import sys
import tarfile

path, kind, digest = sys.argv[1:]
if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
    sys.exit("missing or invalid Buildx image digest")

with tarfile.open(path) as archive:
    def read(name):
        return archive.extractfile(name).read()

    def get_blob(value):
        data = read("blobs/" + value.replace(":", "/", 1))
        if "sha256:" + hashlib.sha256(data).hexdigest() != value:
            sys.exit(f"invalid OCI blob {value}")
        return json.loads(data)

    def platforms(descriptor):
        media_type = descriptor["mediaType"]
        value = get_blob(descriptor["digest"])
        if media_type.endswith("index.v1+json") or media_type.endswith("manifest.list.v2+json"):
            return [p for entry in value["manifests"] for p in platforms(entry)]
        config = get_blob(value["config"]["digest"])
        return [(config.get("os"), config.get("architecture"))]

    index_bytes = read("index.json")
    entries = json.loads(index_bytes)["manifests"]
    if "sha256:" + hashlib.sha256(index_bytes).hexdigest() != digest:
        entries = [entry for entry in entries if entry["digest"] == digest]
    if not entries:
        sys.exit(f"Buildx digest is absent from the local OCI index: {digest}")
    actual = [p for entry in entries for p in platforms(entry) if p[0] == "linux"]
    if actual != [("linux", kind)]:
        sys.exit(f"expected linux/{kind}, got {actual}")
    print(f"Verified OCI image linux/{kind} at {digest}")
