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

# Build every native Go fuzz test (func FuzzXxx(f *testing.F)) of the modules
# below.
for module in . modules/core cmd/wasm; do
  cd "$SRC/go-feature-flag/$module"
  # go list only lists this module's packages, not nested modules.
  for line in $(go list -f '{{.Dir}}|{{.ImportPath}}' ./...); do
    dir=${line%|*}
    pkg=${line#*|}
    fuzzers=$(grep -ohP '^func \KFuzz\w*(?=\(\w+ \*testing\.F\))' "$dir"/*_test.go 2>/dev/null || true)
    [ -z "$fuzzers" ] && continue

    # go-118-fuzz-build compiles every _test.go file of the package and cannot
    # mix in external test packages (package foo_test), so drop them.
    grep -l '^package \w*_test$' "$dir"/*_test.go | xargs -r rm

    for fuzzer in $fuzzers; do
      # Reads ../../testdata at startup, which does not exist at fuzz time.
      [ "$fuzzer" = FuzzOFREPEvaluate ] && continue
      compile_native_go_fuzzer_v2 "$pkg" "$fuzzer" "$fuzzer"
    done
  done
done
