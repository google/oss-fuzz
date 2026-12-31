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

set -eu

UPSTREAM_BUILD_SH="$SRC/MapServer/fuzzers/build.sh"
PATCHED_BUILD_SH="$(mktemp /tmp/mapserver_build.XXXXXX.sh)"
trap 'rm -f "$PATCHED_BUILD_SH"' EXIT

cp "$UPSTREAM_BUILD_SH" "$PATCHED_BUILD_SH"

# TODO: Move these Ubuntu 24.04 compatibility fixes upstream to
# MapServer/MapServer fuzzers/build.sh:
#  1. Replace removed Ubuntu 20.04 package name libproj15 with libproj25.
#  2. Disable optional GDAL external deps (OpenSSL, curl, external TIFF, etc.)
#     not included in the static fuzzer link line.
#  3. Link libfreetype's Ubuntu 24.04 static dependencies (bz2, brotli, png).
if grep -q 'BUILD_SH_FROM_REPO' "$PATCHED_BUILD_SH"; then
  sed -i 's|^BUILD_SH_FROM_REPO=.*|BUILD_SH_FROM_REPO="$0"|' "$PATCHED_BUILD_SH"
  grep -q '^BUILD_SH_FROM_REPO="\$0"$' "$PATCHED_BUILD_SH"
fi

sed -i 's|\blibproj15\b|libproj25|g' "$PATCHED_BUILD_SH"

if ! grep -q -E -- '-DGDAL_USE_OPENSSL=OFF|-DGDAL_USE_EXTERNAL_LIBS=OFF' "$PATCHED_BUILD_SH"; then
  sed -i 's|-DGDAL_BUILD_OPTIONAL_DRIVERS:BOOL=OFF|-DGDAL_BUILD_OPTIONAL_DRIVERS:BOOL=OFF -DGDAL_USE_OPENSSL=OFF -DGDAL_USE_CURL=OFF -DGDAL_USE_DEFLATE=OFF -DGDAL_USE_ZSTD=OFF -DGDAL_USE_WEBP=OFF -DGDAL_USE_LERC=OFF -DGDAL_USE_TIFF_INTERNAL=ON -DGDAL_USE_GEOTIFF_INTERNAL=ON|' "$PATCHED_BUILD_SH"
  grep -q -- '-DGDAL_USE_OPENSSL=OFF' "$PATCHED_BUILD_SH"
fi

if ! grep -q -- '-lbrotlicommon' "$PATCHED_BUILD_SH"; then
  sed -i 's|-lfreetype |-lfreetype -lbz2 -lbrotlidec -lbrotlicommon -lpng |' "$PATCHED_BUILD_SH"
  grep -q -- '-lbrotlicommon' "$PATCHED_BUILD_SH"
fi

bash -eux "$PATCHED_BUILD_SH"
