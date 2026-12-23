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

TARGETS=(
  parse_xml
  parse_xpath
  eval_xpath
  compile_xslt
  transform_xslt
)

cd "$SRC/jits-xslt-solution"
cargo fuzz build -O --debug-assertions

for target in "${TARGETS[@]}"; do
  cp "fuzz/target/x86_64-unknown-linux-gnu/release/${target}" "$OUT/${target}"
done

# Package seed corpora for XML and XSLT targets
zip -j "$OUT/parse_xml_seed_corpus.zip" corpus/*.xml tests/security/xml/*.xml
zip -j "$OUT/compile_xslt_seed_corpus.zip" corpus/*.xsl
zip -j "$OUT/transform_xslt_seed_corpus.zip" corpus/*.xml corpus/*.xsl
