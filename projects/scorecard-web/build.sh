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

goroot=$(go env GOROOT)
gomodcache=$(go env GOMODCACHE)
if [[ "$goroot" == "$gomodcache"* ]]; then
  tmp_go=$(mktemp -d)
  cp -r "$goroot/." "$tmp_go"
  export GOROOT="$tmp_go"
  export PATH="$tmp_go/bin:$PATH"
  export GOTOOLCHAIN=local
fi

compile_native_go_fuzzer_v2 github.com/ossf/scorecard-infra/api/app/server FuzzVerifyWorkflow FuzzVerifyWorkflow
compile_native_go_fuzzer_v2 github.com/ossf/scorecard-infra/api/app/server FuzzExtractCertInfo FuzzLoadCertificates
