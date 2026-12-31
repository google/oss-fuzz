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

BUILD_DIR=$WORK/build
mkdir -p "$BUILD_DIR"

COMMON_INCLUDES=(
    -I$SRC/estoraged_shims
    -I$SRC/estoraged/include
    -I$SRC/estoraged/src
    -I$SRC
)

LIB_SRCS=(
    $SRC/estoraged/src/erase/pattern.cpp
    $SRC/estoraged/src/erase/zero.cpp
    $SRC/estoraged/src/erase/cryptoErase.cpp
    $SRC/estoraged/src/erase/sanitize.cpp
    $SRC/estoraged/src/erase/verifyDriveGeometry.cpp
    $SRC/estoraged/src/util.cpp
    $SRC/estoraged/src/estoraged.cpp
    $SRC/estoraged/src/getConfig.cpp
    $SRC/estoraged/src/runCommand.cpp
    $SRC/fuzzer_stubs.cc
)

OBJS=()
for src in "${LIB_SRCS[@]}"; do
    obj="$BUILD_DIR/$(basename "${src%.*}").o"
    $CXX $CXXFLAGS -std=c++23 "${COMMON_INCLUDES[@]}" -c "$src" -o "$obj"
    OBJS+=("$obj")
done

TARGETS=(
    estoraged_fuzzer
    estoraged_luks_fuzzer
    estoraged_config_fuzzer
)

for target in "${TARGETS[@]}"; do
    $CXX $CXXFLAGS -std=c++23 "${COMMON_INCLUDES[@]}" \
        "$SRC/${target}.cc" \
        "${OBJS[@]}" \
        -o "$OUT/${target}" \
        $LIB_FUZZING_ENGINE
    cp "$SRC/estoraged.dict" "$OUT/${target}.dict"
done

python3 "$SRC/generate_seeds.py" "$OUT"
