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

FROM gcr.io/oss-fuzz-base/base-builder-python:ubuntu-24-04
RUN apt-get update && apt-get install -y cmake jq protobuf-compiler
RUN git clone --depth 1 https://github.com/onnx/onnx.git onnx && \
    cd onnx && \
    git submodule update --init --recursive
# Use the same dependency inventory as the checked-out ONNX CMake build.
# Verify the source archives before unpacking them for offline FetchContent.
RUN set -eu; \
    sbom="$SRC/onnx/sbom.cdx.json"; \
    nanobind_version=$(jq -er '.components[] | select(.name == "nanobind") | .version' "$sbom"); \
    pip install "scikit-build-core>=0.11" "nanobind==$nanobind_version"; \
    for dep in protobuf abseil-cpp; do \
        component=$(jq -ce --arg dep "$dep" '.components[] | select(.name == $dep)' "$sbom"); \
        url=$(printf '%s\n' "$component" | jq -er '.externalReferences[] | select(.type == "distribution") | .url'); \
        digest=$(printf '%s\n' "$component" | jq -er '.hashes[] | select(.alg == "SHA-256") | .content'); \
        wget -nv -O /tmp/dep.tar.gz "$url"; \
        printf '%s  /tmp/dep.tar.gz\n' "$digest" | sha256sum --check --strict; \
        mkdir -p "/deps/$dep"; \
        tar -xzf /tmp/dep.tar.gz --strip-components=1 -C "/deps/$dep"; \
    done; \
    rm /tmp/dep.tar.gz
WORKDIR $SRC
COPY build.sh $SRC/
