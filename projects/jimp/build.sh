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

# Upstream requires Node 22 and the pnpm version pinned in package.json.
npm install --global n
n 22
hash -r
npm install --global "$(jq -r .packageManager package.json)"

pnpm install
pnpm build
pnpm add -w -D --allow-build=@jazzer.js/fuzzer @jazzer.js/core 'jimp@workspace:*'

# Build Fuzzers.
compile_javascript_fuzzer jimp fuzz.js -i jimp

# Coverage builds copy $SRC while following symlinks. The links pnpm creates
# between workspace packages are recursive and would fill up the disk. The copy
# in $OUT keeps its links.
find $SRC/jimp -type l -delete
