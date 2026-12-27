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

export LC_ALL=C

cd $SRC/tapyrus-core

# OSS-Fuzz's compiler and flags are used as given: the per-configuration flags
# are emptied so CMake does not append its own -O2 -g, and the engine is linked
# last.
cmake -S . -B build_oss_fuzz \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DCMAKE_C_FLAGS_RELWITHDEBINFO="" \
  -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="" \
  -DCMAKE_CXX_STANDARD_LIBRARIES="$LIB_FUZZING_ENGINE" \
  -DCMAKE_PROJECT_Tapyrus_INCLUDE="$SRC/force_static_libs.cmake" \
  -DBUILD_DAEMON=OFF -DBUILD_GUI=OFF -DBUILD_CLI=OFF \
  -DENABLE_WALLET=OFF -DENABLE_TESTS=ON -DENABLE_BENCH=OFF \
  -DBUILD_FUZZ_TEST=ON \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo

cmake --build build_oss_fuzz --target fuzz_all -j "$(nproc)"

for target_path in build_oss_fuzz/bin/fuzz_*; do
  fuzz_target="$(basename "${target_path}")"
  cp "${target_path}" "$OUT/${fuzz_target}"

  seed_dir="src/test/fuzz/fuzz_seed_pool/${fuzz_target#fuzz_}"
  if [ -d "${seed_dir}" ]; then
    zip --recurse-paths --quiet --junk-paths "$OUT/${fuzz_target}_seed_corpus.zip" "${seed_dir}"
  fi
done

if ls $SRC/*.dict $SRC/*.options > /dev/null 2>&1; then
  cp $SRC/*.dict $SRC/*.options $OUT/
fi
