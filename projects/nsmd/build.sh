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

# Dynamically discover libnsm C sources (excluding requester/ which depends on
# libmctp and test/) so newly added upstream files do not break the build.
mapfile -t LIBNSM_SRCS < <(
    find "$SRC/nsmd/libnsm" -name '*.c' \
        -not -path '*/requester/*' \
        -not -path '*/test/*' | sort
)
if [ ${#LIBNSM_SRCS[@]} -eq 0 ]; then
    echo "ERROR: No libnsm C source files found" >&2
    exit 1
fi

rm -f *.o libnsm.a

# Compile C library files (flatten relative path into .o name to avoid collisions)
for f in "${LIBNSM_SRCS[@]}"; do
    rel="${f#"$SRC/nsmd/libnsm/"}"
    obj="${rel//\//_}"
    obj="${obj%.c}.o"
    $CC $CFLAGS -c "$f" \
        -DENABLE_SYSTEM_GUID \
        -DENABLE_GRACE_SPI_OPERATIONS \
        -I$SRC/nsmd \
        -I$SRC/nsmd/libnsm \
        -I$SRC/nsmd/libnsm/fpga \
        -I$SRC/nsmd/common \
        -o "$obj"
done
ar rcs libnsm.a *.o

# Compile and link each C++ fuzzer harness into a separate executable
for f in $SRC/decode_*_fuzzer.cc $SRC/nsm_*_fuzzer.cc; do
    name=$(basename "$f" .cc)
    $CXX $CXXFLAGS -std=c++23 \
        -DENABLE_SYSTEM_GUID \
        -DENABLE_GRACE_SPI_OPERATIONS \
        -I$SRC/nsmd \
        -I$SRC/nsmd/libnsm \
        -I$SRC/nsmd/libnsm/fpga \
        -I$SRC/nsmd/common \
        "$f" \
        libnsm.a \
        -o "$OUT/$name" \
        $LIB_FUZZING_ENGINE \
        -lm
    cp $SRC/nsm.dict "$OUT/$name.dict"
done

cp $SRC/*.options "$OUT/"
python3 $SRC/generate_seeds.py "$OUT"
