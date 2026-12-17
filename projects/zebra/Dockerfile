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

# OSS-Fuzz build environment for the Zebra coverage-guided fuzz suite.
#
# base-builder-rust ships the nightly toolchain + cargo-fuzz pre-installed
# (https://google.github.io/oss-fuzz/getting-started/new-project-guide/rust-lang/).
FROM gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04

# System deps the Zebra workspace needs beyond base-builder-rust:
#   - cmake / clang / libclang-dev: librocksdb-sys always runs bindgen, so
#     libclang is a workspace-wide build dependency.
#   - protobuf-compiler: zebra-rpc pulls tonic, whose build script invokes protoc.
#   - libjpeg-dev / zlib1g-dev / libyaml-dev: required by the base-builder
#     Introspector compile step, which runs `apt-get install` without
#     `apt-get update` after this Dockerfile clears /var/lib/apt/lists.
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        cmake clang libclang-dev protobuf-compiler \
        libjpeg-dev zlib1g-dev libyaml-dev && \
    rm -rf /var/lib/apt/lists/*

# Preinstall Rust 1.97.0 (LLVM 22) for SANITIZER=coverage builds so raw
# profiles match the LLVM 22 llvm-profdata/llvm-cov tools in
# base-runner:ubuntu-24-04.
RUN rustup toolchain install 1.97.0 --profile minimal

# Two clones: the harnesses are versioned in Zebra alongside the code they
# exercise, while the binary seed archives live in a separate repository so that
# ~17 MB of opaque compressed data stays out of the consensus node's git
# history. build.sh reads seeds from $SRC/corpora/seeds/.
RUN git clone --depth 1 https://github.com/ZcashFoundation/zebra $SRC/zebra
RUN git clone --depth 1 https://github.com/ZcashFoundation/zebra-fuzz-corpora $SRC/corpora
WORKDIR $SRC/zebra
COPY build.sh $SRC/
