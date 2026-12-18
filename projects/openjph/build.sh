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

# Build the fuzz targets
cd $SRC
mkdir build/
cd build/
cmake $SRC/OpenJPH -DBUILD_SHARED_LIBS=OFF -DOJPH_BUILD_FUZZER=ON -DCMAKE_CXX_FLAGS="$CXXFLAGS" -DCMAKE_C_FLAGS="$CFLAGS"
make -j$(nproc)

# Install every built fuzz target (wildcard over the fuzzing build dir)
cp fuzzing/ojph_*_fuzz_target $OUT/

# Install every dictionary shipped with the targets
cp fuzzing/*.dict $OUT/ 2>/dev/null || true

# Build the seed corpora
cd $SRC
rm -f $OUT/*_seed_corpus.zip

# Stock seed shipped with the encode target (upstream repository)
[ -f $SRC/OpenJPH/fuzzing/seed_corpus/ojph_compress_fuzz_target/w128_h128_b2_79_b3_09.bin ] && \
  zip -j $OUT/ojph_compress_fuzz_target_seed_corpus.zip \
      $SRC/OpenJPH/fuzzing/seed_corpus/ojph_compress_fuzz_target/w128_h128_b2_79_b3_09.bin || true

# Every fuzz target receives the full .j2c corpus of the corpus repository
for b in $OUT/ojph_*_fuzz_target; do
  t=$(basename "$b")
  zip -j $OUT/${t}_seed_corpus.zip jp2k_test_codestreams/openjph/*.j2c || true
done
