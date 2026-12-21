# Copyright 2022 Google LLC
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

RUN apt-get update && apt-get install -y make autoconf automake libtool \
	zlib1g-dev libffi-dev build-essential libxml2-dev libzstd-dev zstd

RUN git clone --depth 1 https://github.com/wasmerio/wasmer-engine wasmer

RUN mkdir -p $SRC/.llvm && curl --retry 3 --proto '=https' --tlsv1.2 -fsSL \
    https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.5/LLVM-23.1.5-Linux-X64.tar.zst | \
    tar -I 'zstd --long=30' -xf - --strip-components=1 -C $SRC/.llvm

WORKDIR $SRC/wasmer

ENV RUSTUP_TOOLCHAIN=nightly

RUN cargo install --locked cargo-fuzz

COPY build.sh default.options $SRC/
