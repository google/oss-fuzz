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

cd $SRC/libmaxminddb

cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=OFF \
  -DBUILD_TESTING=OFF \
  -DMAXMINDDB_BUILD_BINARIES=OFF \
  -DMAXMINDDB_INSTALL=OFF
cmake --build build -j"$(nproc)"

# Upstream harness: t/fuzz_mmdb.c (see README.fuzzing.md). It opens the input as
# an MMDB database and walks the lookup result, so it exercises the full parser.
$CC $CFLAGS -I src -I include -I build/generated -c t/fuzz_mmdb.c -o fuzz_mmdb.o
$CXX $CXXFLAGS fuzz_mmdb.o build/libmaxminddb.a $LIB_FUZZING_ENGINE -o $OUT/fuzz_mmdb

cp $SRC/mmdb_seed_corpus.zip $OUT/fuzz_mmdb_seed_corpus.zip
