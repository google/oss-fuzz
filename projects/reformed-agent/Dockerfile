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

# Preinstall current nightly (for -Zsanitizer=address) and Rust 1.98.0 (LLVM 22)
# so SANITIZER=coverage raw profiles match base-runner:ubuntu-24-04's LLVM 22 tools.
RUN rustup toolchain install nightly --profile minimal --component rust-src && \
    rustup toolchain install 1.98.0 --profile minimal --component rust-src && \
    rustup default nightly
ENV RUSTUP_TOOLCHAIN=nightly

# cmake/pkg-config/zip build native crates and seed archives; libjpeg-dev,
# zlib1g-dev and libyaml-dev satisfy the base-builder Introspector compile step
# after /var/lib/apt/lists is cleared.
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake \
    pkg-config \
    zip \
    libjpeg-dev \
    zlib1g-dev \
    libyaml-dev \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/yungSNAT/reformed-agent.git $SRC/reformed-agent
WORKDIR $SRC/reformed-agent
COPY build.sh $SRC/
