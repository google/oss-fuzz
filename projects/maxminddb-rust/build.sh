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

cargo fuzz build -O
cp fuzz/target/x86_64-unknown-linux-gnu/release/{decode,reader} $OUT/

# The size limit is the one that the project's own fuzz workflow uses.
find test-data/test-data test-data/bad-data -name '*.mmdb' -size -32768c \
  -exec zip -jq $OUT/reader_seed_corpus.zip {} +
