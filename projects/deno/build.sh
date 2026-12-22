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

cd $SRC/deno

export CARGO_INCREMENTAL=0

# Strip sanitizer and coverage flags from C/C++ compiler flags.
# The Rust compiler handles sanitizer instrumentation via RUSTFLAGS.
export CFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only"
export CXXFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only -stdlib=libc++"

# Deno uses --export-dynamic-symbol-list which requires lld
export RUSTFLAGS="$RUSTFLAGS -Clink-arg=-fuse-ld=lld"

BUILD_JOBS=$(($(nproc) / 8))
if [ "$BUILD_JOBS" -lt 1 ]; then
  BUILD_JOBS=1
fi
cargo build --release --target x86_64-unknown-linux-gnu -j"$BUILD_JOBS"

cp target/x86_64-unknown-linux-gnu/release/deno $OUT/
