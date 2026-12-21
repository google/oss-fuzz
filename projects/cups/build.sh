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

TMP_BUILD_SCRIPT="$(mktemp /tmp/cups_build.XXXXXX.sh)"
trap 'rm -f "$TMP_BUILD_SCRIPT"' EXIT
cp "$SRC/fuzzing/projects/cups/oss_fuzz_build.sh" "$TMP_BUILD_SCRIPT"
sed -i 's|--enable-unit-tests ||g' "$TMP_BUILD_SCRIPT"

if [ "${SANITIZER:-}" = "memory" ]; then
  export CFLAGS="${CFLAGS:-} -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0"
  export CXXFLAGS="${CXXFLAGS:-} -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0"
  export CPPFLAGS="${CPPFLAGS:-} -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0"
  sed -i 's|\./configure --enable-static --disable-shared|./configure --enable-static --disable-shared --disable-dbus|' "$TMP_BUILD_SCRIPT"
  sed -i '/cp -r .*fuzzer\/\. .*ossfuzz\//a\sed -i "s/-D_FORTIFY_SOURCE=3/-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0/g" "$SRC/cups/ossfuzz/Makefile"' "$TMP_BUILD_SCRIPT"
  grep -q -- '--disable-dbus' "$TMP_BUILD_SCRIPT"
  grep -q -- '-D_FORTIFY_SOURCE=0' "$TMP_BUILD_SCRIPT"
fi

bash -eu "$TMP_BUILD_SCRIPT"
