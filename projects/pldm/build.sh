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

# Build libpldm as a static library with OSS-Fuzz sanitizer and coverage flags
# so binary PLDM decoders are instrumented alongside the pldm C++ parsers.
LIBPLDM_BUILD=$WORK/libpldm_build
LIBPLDM_PREFIX=$WORK/libpldm_install
rm -rf "$LIBPLDM_BUILD" "$LIBPLDM_PREFIX"

meson setup "$LIBPLDM_BUILD" "$SRC/libpldm" \
    --prefix="$LIBPLDM_PREFIX" \
    --libdir=lib \
    --buildtype=plain \
    --default-library=static \
    -Db_lundef=false \
    -Dwerror=false \
    -Dtests=false \
    -Dbindings=[] \
    -Dtools=[]
ninja -C "$LIBPLDM_BUILD" install

# Compile fuzzers against upstream pldm headers with minimal D-Bus/logging shims
$CXX $CXXFLAGS -std=c++23 \
    -I$SRC/pldm_shims \
    -I$SRC/pldm \
    -I$LIBPLDM_PREFIX/include \
    $SRC/pldm/fw-update/package_parser.cpp \
    $SRC/pldm_package_parser_fuzzer.cc \
    -o $OUT/pldm_package_parser_fuzzer \
    $LIB_FUZZING_ENGINE "$LIBPLDM_PREFIX/lib/libpldm.a"

$CXX $CXXFLAGS -std=c++23 \
    -I$SRC/pldm_shims \
    -I$SRC/pldm \
    -I$LIBPLDM_PREFIX/include \
    $SRC/pldm/libpldmresponder/pdr_utils.cpp \
    $SRC/pldm_fru_table_fuzzer.cc \
    -o $OUT/pldm_fru_table_fuzzer \
    $LIB_FUZZING_ENGINE "$LIBPLDM_PREFIX/lib/libpldm.a"

# Generate deterministic structured seed corpora and copy dictionary
SEED_ROOT=$WORK/generated_seeds
rm -rf "$SEED_ROOT"
python3 $SRC/generate_seeds.py "$SEED_ROOT"

if [ -f "$SRC/pldm/fw-update/test/test_pkg" ]; then
    cp "$SRC/pldm/fw-update/test/test_pkg" "$SEED_ROOT/seeds/package_parser/upstream_test_pkg.bin"
fi

zip -j $OUT/pldm_package_parser_fuzzer_seed_corpus.zip "$SEED_ROOT"/seeds/package_parser/*
zip -j $OUT/pldm_fru_table_fuzzer_seed_corpus.zip "$SEED_ROOT"/seeds/fru_table/*
cp $SRC/pldm_package_parser_fuzzer.dict $OUT/
