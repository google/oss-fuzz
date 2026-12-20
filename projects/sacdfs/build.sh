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

cd "$SRC/sacdfs"

# Generate seed corpora from the synthetic test corpus (examples/fuzz_seeds.rs).
corpus_dir=$(mktemp -d)
trap 'rm -rf "$corpus_dir"' EXIT
cargo run --locked --example fuzz_seeds -- "$corpus_dir"

# Build every cargo-fuzz target in release mode (fuzz/Cargo.toml keeps overflow-checks = true).
cargo fuzz build -O

target_triple="${ARCHITECTURE:-x86_64}-unknown-linux-gnu"
target_dir="$SRC/sacdfs/fuzz/target/$target_triple/release"

while IFS= read -r target; do
    cp "$target_dir/$target" "$OUT/$target"
    if [ -d "$corpus_dir/$target" ]; then
        (cd "$corpus_dir/$target" && zip -q -r "$OUT/${target}_seed_corpus.zip" .)
    fi
done < <(cargo fuzz list)
