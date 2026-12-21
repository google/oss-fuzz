#!/bin/bash -eu
# Copyright 2023 Google LLC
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
pip3 install .

if [ "$SANITIZER" = "address" ]
then
  # Enable pysecsan
  export ENABLE_PYSECSAN="1"
fi

# Build outside the checkout: it has an h5py directory without the compiled
# modules.
cd $SRC

# PyInstaller imports h5py to find its compiled modules, which needs the
# sanitizer runtime in sanitizer builds.
python_runtime=()
if [ -f "$OUT/sanitizer_with_fuzzer.so" ]; then
  python_runtime=(env LD_PRELOAD="$OUT/sanitizer_with_fuzzer.so" \
    ASAN_OPTIONS=detect_leaks=0)
fi

# Build fuzzers in $OUT. PyInstaller does not find numpy._core._exceptions on
# its own.
for fuzzer in $(find $SRC -name 'fuzz_*.py'); do
  "${python_runtime[@]}" compile_python_fuzzer $fuzzer \
    --hidden-import=numpy._core._exceptions
done
