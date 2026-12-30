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

# Keep base-builder-rust's default PATH so Google's /usr/local/bin/cargo wrapper
# intercepts `cargo fuzz build` during SANITIZER=coverage runs.
export CARGO_HOME="${CARGO_HOME:-/rust}"
# Keep build artefacts outside $SRC and $WORK so coverage builds do not copy
# gigabytes of target/ output into $OUT.
export CARGO_TARGET_DIR="/tmp/reformed-agent-fuzz-target"
export CARGO_PROFILE_RELEASE_LTO=off
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export RUSTFLAGS="${RUSTFLAGS:-} -Ccodegen-units=16"

if [ "${SANITIZER:-}" = "coverage" ]; then
    # base-runner:ubuntu-24-04 ships LLVM 22 llvm-profdata/llvm-cov.
    # /usr/local/bin/cargo turns `cargo fuzz build` into plain `cargo build --bins`
    # for coverage, so Rust 1.98.0 (LLVM 22) produces compatible v10 profraw files.
    export RUSTUP_TOOLCHAIN=1.98.0
    # Avoid instrumenting vendored C deps (aws-lc-sys, libsqlite3-sys) whose
    # remapped header paths break coverage_utils.py HTML indexing.
    export CFLAGS=""
    export CXXFLAGS=""
    rust198_hash="$(rustc +1.98.0 --version --verbose | awk '/^commit-hash:/ {print $2}')"
    rust198_lib="/rust/rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/lib/rustlib/src/rust/library"
    if [ -n "$rust198_hash" ] && [ -d "$rust198_lib" ]; then
        mkdir -p "/rustc/$rust198_hash" 2>/dev/null || true
        cp -r "$rust198_lib" "/rustc/$rust198_hash/" 2>/dev/null || true
    fi
else
    export RUSTUP_TOOLCHAIN=nightly
fi

cd "$SRC/reformed-agent/fuzz"
cargo fuzz build -O

FUZZ_TARGET_OUTPUT_DIR="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release"
copied=0
for target in $(cargo fuzz list); do
    if [ -x "$FUZZ_TARGET_OUTPUT_DIR/$target" ]; then
        cp "$FUZZ_TARGET_OUTPUT_DIR/$target" "$OUT/$target"
        copied=$((copied + 1))
        if [ -d "seeds/$target" ] && find "seeds/$target" -maxdepth 1 -type f | grep -q .; then
            zip -j "$OUT/${target}_seed_corpus.zip" "seeds/$target/"*
        fi
        if [ -f "dictionaries/${target}.dict" ]; then
            cp "dictionaries/${target}.dict" "$OUT/${target}.dict"
        fi
        if [ -f "options/${target}.options" ]; then
            cp "options/${target}.options" "$OUT/${target}.options"
        fi
    fi
done

echo "Copied $copied fuzz targets into $OUT:"
ls -la "$OUT"
if [ "$copied" -eq 0 ]; then
    echo "ERROR: No fuzz targets copied from $FUZZ_TARGET_OUTPUT_DIR" >&2
    ls -la "$FUZZ_TARGET_OUTPUT_DIR" >&2 || true
    exit 1
fi
