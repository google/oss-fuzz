#!/usr/bin/env bash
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
set -euo pipefail

# OSS-Fuzz build entrypoint for Talon.
#
# Delegates directly to `.clusterfuzzlite/build.sh` inside the checked-out
# Talon repository so ClusterFuzzLite and OSS-Fuzz share one offline build
# and `$OUT/<target>_seed_corpus.zip` packaging implementation without drift.

if [[ -n "${SRC:-}" && -d "${SRC}/talon" ]]; then
  REPO_DIR="${SRC}/talon"
elif [[ -f ".clusterfuzzlite/build.sh" ]]; then
  REPO_DIR="$(pwd)"
else
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  REPO_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
fi

cd "${REPO_DIR}"

if [[ ! -f ".clusterfuzzlite/build.sh" ]]; then
  echo "error: expected .clusterfuzzlite/build.sh in ${REPO_DIR}" >&2
  exit 1
fi

exec bash .clusterfuzzlite/build.sh "$@"
