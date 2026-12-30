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

# base-builder-rust pins an older nightly (nightly-2025-09-05), while takumi
# requires rust-version = "1.101" (edition 2024). Match .github/workflows/fuzz.yml
# and include llvm-tools-preview for OSS-Fuzz coverage builds.
ENV RUSTUP_TOOLCHAIN=nightly-2026-12-25
RUN rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --component llvm-tools-preview

RUN git clone --depth 1 https://github.com/kane50613/takumi.git $SRC/takumi
WORKDIR $SRC/takumi

# Pre-fetch crates.io and git-patched dependencies (kane50613/fontations and
# kane50613/harfrust) declared in fuzz/Cargo.toml while network is available.
RUN cargo fetch --manifest-path $SRC/takumi/fuzz/Cargo.toml

COPY build.sh *.dict *.options $SRC/
