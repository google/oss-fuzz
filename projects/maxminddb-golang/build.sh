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

# The adapter compiles all test files of a directory as one package, so remove
# those that are in an external test package.
grep -lr --include='*_test.go' '^package .*_test$' . | xargs rm

module=github.com/oschwald/maxminddb-golang/v2

for target in Database Lookup Networks Decode; do
  compile_native_go_fuzzer_v2 $module Fuzz$target fuzz_${target,,}
done
compile_native_go_fuzzer_v2 $module/internal/decoder FuzzCursorPreflight \
  fuzz_cursor_preflight

# The adapter for native Go fuzz targets drops the first byte of each input, so
# put an extra byte before each database. The size limit is the one that
# getAllTestMMDBFiles in fuzz_test.go uses.
mkdir $WORK/seeds
find testdata/test-data testdata/bad-data -name '*.mmdb' -size -5000c |
  while read -r file; do
    { printf '\0'; cat "$file"; } > $WORK/seeds/$(basename "$file")
  done
for target in database lookup networks; do
  zip -jqr $OUT/fuzz_${target}_seed_corpus.zip $WORK/seeds
done
