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

build_dir="$WORK/build"
rm -rf "$build_dir"
mkdir -p "$build_dir"

extra_flags="-DDO_RANGE_CHECK_CLAMP=1"
extra_cmake_flags=()
if [[ "${CFLAGS:-}" == *sanitize=memory* ]]; then
  # MemorySanitizer requires all code writing to memory to be instrumented.
  # Disable hand-written assembly (e.g., yasm) for MSan builds, matching
  # projects/libaom/build.sh and AVM's GitHub CI MSan workflow.
  extra_cmake_flags+=("-DAVM_TARGET_CPU=generic")
  # Use a smaller per-allocation cap under MSan (shadow memory overhead).
  extra_flags+=" -DAVM_MAX_ALLOCABLE_MEMORY=536870912"
else
  extra_flags+=" -DAVM_MAX_ALLOCABLE_MEMORY=1073741824"
fi

cmake -S "$SRC/avm" -B "$build_dir" \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DAVM_EXTRA_C_FLAGS="$extra_flags" \
  -DAVM_EXTRA_CXX_FLAGS="$extra_flags" \
  -DCONFIG_PIC=1 \
  -DCONFIG_AV2_ENCODER=0 \
  -DCONFIG_SIZE_LIMIT=1 \
  -DDECODE_HEIGHT_LIMIT=12288 \
  -DDECODE_WIDTH_LIMIT=12288 \
  -DENABLE_APPS=0 \
  -DENABLE_DOCS=0 \
  -DENABLE_EXAMPLES=0 \
  -DENABLE_TESTS=0 \
  -DENABLE_TOOLS=0 \
  "${extra_cmake_flags[@]}"

cmake --build "$build_dir" --parallel "$(nproc)"

"$CXX" $CXXFLAGS -std=c++17 \
  -I"$SRC/avm" -I"$build_dir" \
  "$SRC/avm/examples/av2_dec_fuzzer.cc" \
  -o "$OUT/av2_dec_fuzzer" \
  "$LIB_FUZZING_ENGINE" "$build_dir/libavm.a"
