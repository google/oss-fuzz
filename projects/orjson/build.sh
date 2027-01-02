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
################################################################################

# The extension is Rust, so without the flags below libFuzzer gets no coverage
# from it, AddressSanitizer does not check it, and its capacity checks, which
# are debug_assert!, are compiled out.
export RUSTFLAGS=""
if [[ "$SANITIZER" == "address" || "$SANITIZER" == "undefined" ]]; then
  RUSTFLAGS="-Cdebug-assertions=yes -Coverflow-checks=yes"
  RUSTFLAGS+=" -Cdebuginfo=1 -Cforce-frame-pointers"
  RUSTFLAGS+=" -Cpasses=sancov-module"
  RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-level=4"
  RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-inline-8bit-counters"
  RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-pc-table"
  RUSTFLAGS+=" -Cllvm-args=-sanitizer-coverage-trace-compares"
  if [[ "$SANITIZER" == "address" ]]; then
    RUSTFLAGS+=" -Zsanitizer=address"
  fi
  if [[ "$SANITIZER" == "undefined" ]]; then
    # The runtime preloaded for Python fuzzers may lack this check's handler.
    export CFLAGS="${CFLAGS:-} -fno-sanitize=function"
  fi
  # Fat LTO does not link with this instrumentation.
  export CARGO_PROFILE_RELEASE_LTO=off
  # Naming the target keeps RUSTFLAGS away from build scripts.
  export MATURIN_PEP517_ARGS="--target x86_64-unknown-linux-gnu"
fi

# fuzz_loads_keycache gets its own orjson, with the key hash cut to 8 bits so
# that collisions happen. The grep stops the build if upstream moves the line.
KEY_HASH='xxhash_rust::xxh3::xxh3_64(key_str.as_bytes())'
KEY_FILE=src/deserialize/pyobject.rs
grep -qF "$KEY_HASH;" "$KEY_FILE"
cp "$KEY_FILE" /tmp/pyobject.rs.orig
sed -i "s/$KEY_HASH;/$KEY_HASH \& 0xff;/" "$KEY_FILE"
python3 -m pip install --force-reinstall --no-deps .
compile_python_fuzzer "$SRC/fuzz_loads_keycache.py"
cp /tmp/pyobject.rs.orig "$KEY_FILE"

python3 -m pip install --force-reinstall --no-deps .
for fuzzer in $(find "$SRC" -maxdepth 1 -name 'fuzz_*.py' ! -name 'fuzz_loads_keycache.py'); do
  args=()
  if [[ "$fuzzer" == *numpy* ]]; then
    # Imported by numpy's C code, where PyInstaller does not see it.
    args+=(--hidden-import=numpy._core._exceptions)
  fi
  compile_python_fuzzer "$fuzzer" "${args[@]}"
done

cp "$SRC"/*.options "$OUT/"
