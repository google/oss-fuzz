#!/bin/bash -eu
# Copyright 2026 The Signari Authors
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


cd "$SRC/signari/engine"
bash -eu fuzz/oss-fuzz-build.sh
# The upstream compiler can report a missing function and still return zero.
count=0
while read -r helper package function target; do
  [[ "$helper" == compile_native_go_fuzzer ]] || continue
  if [[ ! -x "$OUT/$target" ]]; then
    echo "Missing target $target ($package.$function)" >&2
    exit 1
  fi
  count=$((count + 1))
done < fuzz/oss-fuzz-build.sh
test "$count" -gt 0
