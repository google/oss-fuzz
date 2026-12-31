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

# This script is meant to be run by the OSS-Fuzz infrastructure.

cd "$SRC/crabbyavif"

# Build the C/C++ dependencies (dav1d and libyuv) without OSS-Fuzz's clang
# sanitizer/coverage flags, because rustc links its own sanitizer and profiler
# runtimes from a different LLVM version than base-clang.
CFLAGS_SAVE="${CFLAGS:-}"
CXXFLAGS_SAVE="${CXXFLAGS:-}"
export CFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION"
export CXXFLAGS="$CFLAGS ${CXXFLAGS_EXTRA:-}"

(cd sys/dav1d-sys && rm -rf dav1d && bash -e dav1d.cmd)
(cd sys/libyuv-sys && rm -rf libyuv && bash -e libyuv.cmd)

export CFLAGS="$CFLAGS_SAVE"
export CXXFLAGS="$CXXFLAGS_SAVE"

# Disable LTO (incompatible with ASan + sancov) and cap parallel jobs to avoid
# OOM when compiling and linking the fuzz targets with native_av1 enabled.
export CARGO_PROFILE_RELEASE_LTO=false
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"

TARGETS=(
    decode
    decode_with_options
    differential_decode
    capi_decode
    scale
    color_conversion
)

if [[ "${SANITIZER:-}" == "coverage" ]]; then
    # The OSS-Fuzz coverage cargo wrapper intercepts `cargo fuzz build` and
    # builds all 6 fuzz targets in a single `cargo build --bins` invocation.
    cargo fuzz build
else
    for target in "${TARGETS[@]}"; do
        cargo fuzz build -O --debug-assertions "$target"
    done
fi

FUZZ_TARGET_DIR=$(cargo metadata --manifest-path fuzz/Cargo.toml \
    --no-deps --format-version 1 | jq -er '.target_directory')
FUZZ_OUT="$FUZZ_TARGET_DIR/x86_64-unknown-linux-gnu/release"

for target in "${TARGETS[@]}"; do
    cp "$FUZZ_OUT/$target" "$OUT/"
done

# Build seed corpora from CrabbyAvif's tests/data and AOMediaCodec/av1-avif
# (files <= 1 MiB to match the decoder fuzzers' MAX_INPUT_SIZE).
CORPUS_DIR="$WORK/avif_corpus"
OPTIONS_CORPUS_DIR="$WORK/avif_options_corpus"
rm -rf "$CORPUS_DIR" "$OPTIONS_CORPUS_DIR"
mkdir -p "$CORPUS_DIR" "$OPTIONS_CORPUS_DIR"

# Fixed 29-byte zero header prepended to AVIF seeds for decode_with_options so
# every seed parses immediately with default options (codec=dav1d, crop=true).
OPTIONS_HEADER="$WORK/options_header.bin"
head -c 29 /dev/zero > "$OPTIONS_HEADER"

# Collect all .avif files <= 1 MiB (! -size +1048576c) from both seed
# directories (using NUL-delimited output to handle filenames with spaces).
# Naming each file by its SHA-256 hash deduplicates identical seeds and avoids
# basename collisions when zipping a flat archive with `zip -j`. For
# decode_with_options, prepend the 29-byte default options header to each seed.
for seed_root in "$SRC/crabbyavif/tests/data" "$SRC/av1-avif/testFiles"; do
    if [ -d "$seed_root" ]; then
        while IFS= read -r -d '' file; do
            hash=$(sha256sum "$file" | cut -d ' ' -f 1)
            cp "$file" "$CORPUS_DIR/${hash}.avif"
            cat "$OPTIONS_HEADER" "$file" > "$OPTIONS_CORPUS_DIR/${hash}.bin"
        done < <(find "$seed_root" -type f -name '*.avif' ! -size +1048576c -print0)
    fi
done

zip -q -j "$OUT/decode_seed_corpus.zip" "$CORPUS_DIR"/*.avif
cp "$OUT/decode_seed_corpus.zip" "$OUT/differential_decode_seed_corpus.zip"
cp "$OUT/decode_seed_corpus.zip" "$OUT/capi_decode_seed_corpus.zip"
zip -q -j "$OUT/decode_with_options_seed_corpus.zip" "$OPTIONS_CORPUS_DIR"/*.bin
