#!/bin/bash -eu
# Copyright 2022 Google LLC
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

for fuzzer in $(find $SRC -name 'fuzz_*.py'); do
  compile_python_fuzzer $fuzzer
done

# Seed fuzz_structures with the real-world certificates, keys, CRLs, CMS, OCSP
# and TSP messages from the upstream test suite. Seeds are named by content
# hash because several fixtures in different directories share a file name.
mkdir -p $WORK/structures_seeds
find $SRC/asn1crypto/tests/fixtures -type f ! -name '*.md' ! -name '*.txt' |
  while read -r fixture; do
    cp "$fixture" "$WORK/structures_seeds/$(sha1sum < "$fixture" | cut -d' ' -f1)"
  done
zip -jq $OUT/fuzz_structures_seed_corpus.zip $WORK/structures_seeds/*
