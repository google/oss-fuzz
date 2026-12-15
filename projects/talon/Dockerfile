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
FROM gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04

# Match the runner's LLVM 22 coverage format while meeting Talon's Rust 1.96.1 MSRV.
ARG RUST_NIGHTLY=nightly-2026-06-01
ARG CARGO_FUZZ_VERSION=0.13.2

ENV RUST_NIGHTLY=${RUST_NIGHTLY}
ENV RUSTUP_TOOLCHAIN=${RUST_NIGHTLY}

# protobuf-compiler is required by talon-journal/talon-worker prost-build;
# python3 + git are required by scripts/prepare_monoio.py; zip packs seed corpora.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        git \
        protobuf-compiler \
        python3 \
        zip \
    && rm -rf /var/lib/apt/lists/*

RUN rustup toolchain install "${RUST_NIGHTLY}" --profile minimal --component rust-src \
    && rustup default "${RUST_NIGHTLY}" \
    && if [ "$(cargo fuzz --version)" != "cargo-fuzz ${CARGO_FUZZ_VERSION}" ]; then \
        cargo install cargo-fuzz --version "=${CARGO_FUZZ_VERSION}" --locked; \
    fi

RUN git clone --depth 1 https://github.com/milvus-io/talon.git $SRC/talon
WORKDIR $SRC/talon

# Pre-apply Talon's verified Monoio / monoio-http / rustls patches and pre-fetch
# all crates.io dependencies at image build time (when network is available) so
# OSS-Fuzz's network-isolated build.sh phase runs 100% offline.
RUN python3 scripts/prepare_monoio.py \
    && cargo fetch --manifest-path fuzz/core/Cargo.toml --locked \
    && cargo fetch --manifest-path fuzz/Cargo.toml

COPY build.sh $SRC/
RUN chmod +x $SRC/build.sh
