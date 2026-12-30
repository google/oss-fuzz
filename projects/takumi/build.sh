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

cd "$SRC/takumi"

# Disable LTO so it does not conflict with ASan + sancov instrumentation.
export CARGO_PROFILE_RELEASE_LTO=false

# Ensure git-patched forks (kane50613/fontations, kane50613/harfrust) and crates
# are present if ClusterFuzz updated the checkout after image build.
cargo +"$RUSTUP_TOOLCHAIN" fetch --manifest-path fuzz/Cargo.toml

cargo +"$RUSTUP_TOOLCHAIN" fuzz build -O --debug-assertions --fuzz-dir fuzz

TARGET_DIR="$SRC/takumi/fuzz/target/x86_64-unknown-linux-gnu/release"
num_fuzzers=0
for src in fuzz/fuzz_targets/*.rs; do
  name="$(basename "${src%.rs}")"
  cp "$TARGET_DIR/$name" "$OUT/$name"
  num_fuzzers=$((num_fuzzers + 1))
done

if [[ "$num_fuzzers" -eq 0 ]]; then
  echo "No fuzz targets found in fuzz/fuzz_targets/" >&2
  exit 1
fi

# Package seed corpora with flattened unique names so duplicate basenames across
# directories do not collide under zip.
pack_corpus() {
  local target="$1"
  local max_bytes="$2"
  shift 2
  local stage="$WORK/corpus/$target"
  rm -rf "$stage"
  mkdir -p "$stage"

  local count=0
  while IFS= read -r -d '' file; do
    local flat="${file#./}"
    flat="${flat//\//_}"
    cp "$file" "$stage/$flat"
    count=$((count + 1))
  done < <(find "$@" -type f -size "-${max_bytes}c" -print0 2>/dev/null)

  if [[ "$count" -gt 0 ]]; then
    (cd "$stage" && zip -rq "$OUT/${target}_seed_corpus.zip" .)
  fi
}

pack_corpus html 65536 \
  takumi/tests/fixtures-html takumi/tests/fixtures-generated takumi-pdf/fixtures \
  -name '*.html'

pack_corpus font 524288 \
  assets/fonts takumi/tests takumi-pdf/tests \
  \( -name '*.ttf' -o -name '*.otf' -o -name '*.ttc' -o -name '*.woff' -o -name '*.woff2' \)

pack_corpus image 262144 \
  assets/images takumi/tests takumi-core/tests takumi-pdf/tests \
  \( -name '*.png' -o -name '*.jpg' -o -name '*.jpeg' -o -name '*.gif' -o -name '*.webp' -o -name '*.svg' \)

# Copy dictionaries and per-target libFuzzer options into $OUT.
for f in "$SRC"/*.dict "$SRC"/*.options; do
  if [[ -f "$f" ]]; then
    cp "$f" "$OUT/"
  fi
done
