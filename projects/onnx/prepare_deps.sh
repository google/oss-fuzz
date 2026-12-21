#!/bin/bash -eu
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################

# Install the build requirements of an ONNX checkout and stage the native
# dependency sources for its offline CMake build. The build requirements come
# from pyproject.toml; nanobind, protobuf and Abseil come from sbom.cdx.json,
# the inventory ONNX's own CMake build uses. Each archive is verified against
# its SHA-256 digest before it is unpacked.
#
# The Dockerfile runs this script for the checkout cloned into the image, and
# build.sh runs it again for the checkout being built. When the checkout
# declares the same requirements as the last run, nothing is reinstalled.

# Set the options here as well: the shebang's flags do not apply when the
# script is run as `bash prepare_deps.sh`.
set -euo pipefail

onnx_dir=$1
deps_dir=/deps
stamp="$deps_dir/requirements.json"

# A command substitution, unlike process substitution, stops the script when
# the parser fails.
parsed=$(python3 - "$onnx_dir" <<'EOF'
import json
import sys
import tomllib
from pathlib import Path

onnx_dir = Path(sys.argv[1])
with (onnx_dir / "pyproject.toml").open("rb") as f:
    requires = tomllib.load(f)["build-system"]["requires"]
components = {
    component["name"]: component
    for component in json.loads(
        (onnx_dir / "sbom.cdx.json").read_text(encoding="utf-8")
    )["components"]
}


def component(name):
    if name not in components:
        sys.exit(f"sbom.cdx.json has no component named {name!r}")
    return components[name]


def single(values, what, name):
    if len(values) != 1:
        sys.exit(f"sbom.cdx.json: expected one {what} for {name!r}, found {len(values)}")
    return values[0]


declared = {
    "requires": requires,
    "components": {
        name: component(name) for name in ("nanobind", "protobuf", "abseil-cpp")
    },
}
# Line 1: everything the staged environment depends on, in a stable form.
print(json.dumps(declared, sort_keys=True))
# Line 2: the pip requirements, separated by tabs.
print("\t".join(requires + [f"nanobind=={component('nanobind')['version']}"]))
# Remaining lines: name, URL and SHA-256 digest of each source archive,
# separated by tabs.
for name in ("protobuf", "abseil-cpp"):
    entry = component(name)
    url = single(
        [r["url"] for r in entry.get("externalReferences", []) if r.get("type") == "distribution"],
        "distribution URL",
        name,
    )
    digest = single(
        [h["content"] for h in entry.get("hashes", []) if h.get("alg") == "SHA-256"],
        "SHA-256 digest",
        name,
    )
    print(name, url, digest, sep="\t")
EOF
)
mapfile -t lines <<< "$parsed"

declared=${lines[0]}
if [[ -f "$stamp" && "$(cat "$stamp")" == "$declared" ]]; then
  echo "ONNX build requirements and dependency sources are already staged."
  exit 0
fi

IFS=$'\t' read -r -a requirements <<< "${lines[1]}"
pip3 install "${requirements[@]}"

archive=$(mktemp)
for line in "${lines[@]:2}"; do
  IFS=$'\t' read -r name url digest <<< "$line"
  wget -nv -O "$archive" "$url"
  printf '%s  %s\n' "$digest" "$archive" | sha256sum --check --strict
  rm -rf "${deps_dir:?}/$name"
  mkdir -p "$deps_dir/$name"
  tar -xzf "$archive" --strip-components=1 -C "$deps_dir/$name"
done
rm -f "$archive"

printf '%s\n' "$declared" > "$stamp"
