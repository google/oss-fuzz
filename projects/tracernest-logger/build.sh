#!/bin/bash -eu
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################

set -o pipefail

cd "$SRC/tracernest-logger"

PROJECT_NAME="${PROJECT_NAME:-tracernest-logger}"
FUZZ_DIR="oss-fuzz"
FUZZ_DIR="fuzz"

echo "Node.js version: $(node --version)"
echo "npm version: $(npm --version)"
echo "Working directory: $(pwd)"

# Validate fuzzing directory.
if [ ! -d "$FUZZ_DIR" ]; then
    echo "ERROR: Fuzzing directory '$FUZZ_DIR' does not exist."
    ls -la
    exit 1
fi

# Discover fuzz targets recursively.
mapfile -d '' -t targets < <(
    find "$FUZZ_DIR" -type f -name 'fuzz_*.js' -print0
)

if [ "${#targets[@]}" -eq 0 ]; then
    echo "ERROR: No JavaScript fuzz targets found."
    echo "Expected files matching fuzz_*.js inside $FUZZ_DIR"
    find "$FUZZ_DIR" -type f
    exit 1
fi

echo "Found ${#targets[@]} fuzz targets."

printf ' - %s\n' "${targets[@]}"

# Install project dependencies.
npm ci --ignore-scripts

# Build TypeScript sources.
npm run build

# Install Jazzer.js for fuzzing instrumentation.
npm install --no-save --package-lock=false @jazzer.js/core

# Ensure unmatched wildcard patterns expand to nothing.
shopt -s nullglob

# Compile fuzz targets.
for target in "${targets[@]}"; do
    name="$(basename "$target" .js)"

    echo "Compiling fuzz target: $name"

    compile_javascript_fuzzer "$PROJECT_NAME" "$target" --sync

    # Package optional seed corpus.
    seed_dir="$FUZZ_DIR/corpus/$name"

    if [ -d "$seed_dir" ]; then
        seeds=("$seed_dir"/*)

        if [ "${#seeds[@]}" -gt 0 ] && command -v zip >/dev/null 2>&1; then
            echo "Packaging seed corpus: $name"
            zip -j "$OUT/${name}_seed_corpus.zip" "${seeds[@]}"
        fi
    fi
done

echo "Fuzzer compilation completed."
ls -lah "$OUT"