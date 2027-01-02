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
# Build all Magix cargo-fuzz targets and package seed corpora for OSS-Fuzz (ADR-111).
# Build toàn bộ target cargo-fuzz Magix và đóng gói seed corpus cho OSS-Fuzz (ADR-111).
cd "$SRC/magix-runtime"
if ! command -v zip >/dev/null 2>&1; then
  echo "zip is required to package OSS-Fuzz seed corpora" >&2
  exit 1
fi
# Build optimized libFuzzer binaries with cargo-fuzz (preinstalled in base-builder-rust).
# Build binary libFuzzer tối ưu bằng cargo-fuzz (có sẵn trong base-builder-rust).
cargo fuzz build -O
TARGET_TRIPLE="$(rustc -vV | awk '/^host: / {print $2}')"
if [ -z "$TARGET_TRIPLE" ]; then
  TARGET_TRIPLE="x86_64-unknown-linux-gnu"
fi
for target in http_parser hydrate_state router_capture ssr_csp ssr_escape response_headers api_guard_jwt api_guard_full; do
  cp "fuzz/target/${TARGET_TRIPLE}/release/${target}" "$OUT/${target}"
  seed_dir="fuzz/seeds/${target}"
  if [ ! -d "$seed_dir" ] || ! find "$seed_dir" -type f | grep -q .; then
    echo "missing seed files for ${target} in ${seed_dir}" >&2
    exit 1
  fi
  # Preserve raw seed bytes including dotfiles; -j flattens files into the per-target zip.
  # Giữ nguyên byte seed thô kể cả dotfile; -j làm phẳng file vào zip corpus theo target.
  (cd "$seed_dir" && find . -maxdepth 1 -type f -print0 | xargs -0 zip -q -j "$OUT/${target}_seed_corpus.zip")
done
