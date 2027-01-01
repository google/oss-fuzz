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

# Build only the compiler package, as CommonJS, next to the fuzz targets. This
# avoids the Bazel build of the whole Angular monorepo.
cd $SRC/angular/compiler
npm init -y
npm install tslib magic-string @jazzer.js/core \
  typescript@"$(jq -r '.devDependencies.typescript // .dependencies.typescript' ../package.json)"

npx tsc ../packages/compiler/index.ts \
  --rootDir ../packages/compiler --outDir . \
  --module commonjs --moduleResolution bundler \
  --target es2022 --lib es2022,es2024.promise,dom \
  --skipLibCheck --esModuleInterop --experimentalDecorators

mkdir -p $OUT/angular
cp -r $SRC/angular/compiler $OUT/angular/

compile_javascript_fuzzer angular/compiler fuzz_tests/fuzz_parse_template --sync
compile_javascript_fuzzer angular/compiler fuzz_tests/fuzz_parser --sync
