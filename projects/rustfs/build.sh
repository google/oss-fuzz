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

export RUSTUP_TOOLCHAIN=nightly
export PATH="/rust/bin:$PATH"
export CARGO_HOME="$WORK/cargo"
export CARGO_TARGET_DIR="$WORK/target"
export CARGO_BUILD_JOBS=1

cd "$SRC/rustfs/fuzz"
cargo fuzz build -O --no-default-features --features core

FUZZ_TARGET_OUTPUT_DIR="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release"
copied=0
for target in $(cargo fuzz list); do
    if [ -x "$FUZZ_TARGET_OUTPUT_DIR/$target" ]; then
        cp "$FUZZ_TARGET_OUTPUT_DIR/$target" "$OUT/"
        copied=$((copied + 1))
        if [ -d "corpus/$target" ]; then
            zip -j "$OUT/${target}_seed_corpus.zip" corpus/"$target"/*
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
