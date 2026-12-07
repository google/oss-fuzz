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

# The targets only need two libraries of the monorepo, so install what those
# import, at the versions they ask for, and bundle each target into one file.
CORE=$SRC/ayakaleaf-pro/libraries/overleaf-editor-core
FUZZ_DIR=$SRC/ayakaleaf-fuzz
mkdir -p $FUZZ_DIR
cd $FUZZ_DIR
npm init -y > /dev/null

DEPS=$(node -p "
  const { dependencies } = require('$CORE/package.json');
  ['check-types', 'lodash', 'p-map', 'path-browserify', 'utf-8-validate']
    .map(name => name + '@' + dependencies[name]).join(' ')")
# Jazzer.js 2.1.0: the 4.x prebuilds need a newer glibc than base-runner has.
npm install --no-audit --no-fund $DEPS esbuild@0.27.7 @jazzer.js/core@2.1.0

for target in $SRC/ayakaleaf-pro/fuzz/*.fuzz.js; do
  NODE_PATH=$FUZZ_DIR/node_modules npx esbuild $target \
    --bundle --platform=node --format=cjs \
    --external:@jazzer.js/core --external:utf-8-validate \
    --alias:overleaf-editor-core=$CORE \
    --alias:@overleaf/ranges-tracker=$SRC/ayakaleaf-pro/libraries/ranges-tracker/index.cjs \
    --alias:@overleaf/o-error=$SRC/ayakaleaf-pro/libraries/o-error/index.cjs \
    --outfile=$FUZZ_DIR/$(basename $target)
done

for target in $SRC/ayakaleaf-pro/fuzz/*.fuzz.js; do
  compile_javascript_fuzzer ayakaleaf-fuzz $(basename $target) --sync
done
