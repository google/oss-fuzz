#!/bin/bash -eu
# Copyright 2027 Google LLC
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

# go.mod can ask for a newer Go than the one of the image. Go then downloads it
# into the module cache, where the fuzz builder cannot replace the testing
# package: use a copy of it from outside the cache.
GOTOOLCHAIN=auto go version
GOROOT_COPY=/root/.go-solidping
rm -rf "$GOROOT_COPY"
cp -r "$(GOTOOLCHAIN=auto go env GOROOT)" "$GOROOT_COPY"
chmod -R u+w "$GOROOT_COPY"
export GOROOT="$GOROOT_COPY" PATH="$GOROOT_COPY/bin:$PATH" GOTOOLCHAIN=local

go get github.com/AdamKorcz/go-118-fuzz-build/testing

# Every target lives next to the code it covers, in a fuzz_test.go that uses no
# other test file. The fuzz builder compiles all the test files of a directory as
# one package, which fails on those of an external test package: remove them.
find ./internal -name fuzz_test.go -printf '%h\n' | while read -r dir; do
  find "$dir" -maxdepth 1 -name '*_test.go' ! -name fuzz_test.go -delete
done

grep -rHoE --include=fuzz_test.go '^func Fuzz[A-Za-z0-9_]+' ./internal | while IFS=: read -r file line; do
  package=$(go list "$(dirname "$file")")
  target=${line#func }
  compile_native_go_fuzzer_v2 "$package" "$target" "$(basename "$package")_${target}"
done
