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

# OSS-Fuzz's build script for rind: every cargo-fuzz target, with the seed
# corpora sh/fuzz-seed.sh writes. This directory is what google/oss-fuzz's
# projects/rind copies, adding the license header that repo requires; check
# it with that repo's `infra/helper.py check_build`.

cd "$SRC/rind"

# OSS-Fuzz's coverage build fails on debug assertions in std's
# instrumentation, as rustls's build notes.
if [ "$SANITIZER" = "coverage" ]; then
    export RUSTFLAGS="$RUSTFLAGS -C debug-assertions=no"
    export CFLAGS=""
fi

# OSS-Fuzz's runners lack the CPython the python target embeds. The fips
# target loads the FIPS module from beside itself.
export RUSTFLAGS="$RUSTFLAGS -Clink-arg=-Wl,-rpath,\$ORIGIN"
targets=$(cargo fuzz list | grep -vx python)
for target in $targets; do
    cargo fuzz build -O "$target"
done
sh/fuzz-seed.sh
modules=$(find target/x86_64-unknown-linux-gnu/release/build -path '*/rind-fips*/out/lib/librind_fips_module.so')
if [ "$(printf '%s\n' "$modules" | wc -l)" -ne 1 ] || [ -z "$modules" ]; then
    echo "error: expected one FIPS module, found: $modules" >&2
    exit 1
fi
cp "$modules" "$OUT/"

for target in $targets; do
    cp "target/x86_64-unknown-linux-gnu/release/$target" "$OUT/"
    if [ -d "fuzz/corpus/$target" ]; then
        zip -qjr "$OUT/${target}_seed_corpus.zip" "fuzz/corpus/$target"
    fi
done
