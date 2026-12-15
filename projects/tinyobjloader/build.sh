#!/bin/bash -eu
# Copyright 2021 Google LLC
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

# build project
mkdir build && cd build
cmake .. -DBUILD_SHARED_LIBS=OFF
make -j $(nproc)
cp fuzz* $OUT/

# Prepare the corpus and dicts for the fuzzers
(cd "$SRC/tinyobjloader/fuzzer/corpus/mtlx" && zip -qr "$OUT/fuzz_tobj_mtlx_seed_corpus.zip" .)
(cd "$SRC/tinyobjloader/fuzzer/corpus/phys" && zip -qr "$OUT/fuzz_tobj_phys_seed_corpus.zip" .)
(cd "$SRC/tinyobjloader/fuzzer/corpus/refine" && zip -qr "$OUT/fuzz_tobj_refine_seed_corpus.zip" .)
(cd "$SRC/tinyobjloader/fuzzer/corpus/subd" && zip -qr "$OUT/fuzz_tobj_subd_seed_corpus.zip" .)
(cd "$SRC/tinyobjloader/fuzzer/corpus/tess" && zip -qr "$OUT/fuzz_tobj_tess_seed_corpus.zip" .)
cp "$SRC/tinyobjloader/fuzzer/fuzz_tobj_mtlx.dict" "$OUT/"
cp "$SRC/tinyobjloader/fuzzer/fuzz_tobj_phys.dict" "$OUT/"
cp "$SRC/tinyobjloader/fuzzer/fuzz_tobj_refine.dict" "$OUT/"
cp "$SRC/tinyobjloader/fuzzer/fuzz_tobj_subd.dict" "$OUT/"
