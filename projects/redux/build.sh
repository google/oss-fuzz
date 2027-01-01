#!/bin/bash -eu
# Copyright 2023 Google LLC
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

# Install dependencies.
# The upstream build requires Node 22 and the pnpm version pinned in package.json.
npm install -g n
n 22
hash -r
npm install -g "$(jq -r .packageManager package.json | cut -d+ -f1)"
pnpm install
pnpm build
pnpm add -D --ignore-workspace-root-check --allow-build=@jazzer.js/fuzzer @jazzer.js/core

# Build Fuzzers.
compile_javascript_fuzzer redux fuzz.js -i redux --sync

# Coverage builds copy $SRC while following symlinks, so remove the ones created
# by pnpm. The copy in $OUT keeps its links.
find $SRC/redux -type l -delete
