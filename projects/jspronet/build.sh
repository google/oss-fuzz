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
# OSS-Fuzz build script for alx-home/JSProNet.
#
# The four harnesses under fuzz/ live in the JSProNet repository; this script only configures
# the library with the OSS-Fuzz toolchain and links each harness against $LIB_FUZZING_ENGINE.
#
# JSProNet fetches JSProCpp, build_tools, cpp_utils, llhttp, wslay and, when permessage-deflate
# is enabled, zlib through CMake FetchContent. Everything is built by the OSS-Fuzz compilers so
# the dependencies are instrumented together with the library.

# OSS-Fuzz exports CXXFLAGS with -stdlib=libc++; its current libc++ lacks C++23
# std::move_only_function (used by JSProCpp), so build against the image's libstdc++.
CXXFLAGS="${CXXFLAGS//-stdlib=libc++/}"
CXXFLAGS="$CXXFLAGS -static-libstdc++ -Wno-unused-command-line-argument"

cd "$SRC/jspronet"

BUILD_DIR="$WORK/jspronet-build"
cmake -S . -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DJSPRONET_BUILD_TESTS=OFF \
  -DJSPRONET_BUILD_EXAMPLES=OFF \
  -DJSPRONET_BUILD_FUZZERS=ON \
  -DJSPRONET_OSSFUZZ=ON \
  -DJSPRONET_CLANG_TIDY=OFF \
  -DJSPRONET_CLANGD=OFF \
  -DOPENSSL_USE_STATIC_LIBS=ON

HARNESSES=(
  FuzzHttpRequestParser
  FuzzWebSocketHandshake
  FuzzWebSocketProtocol
  FuzzSecurityParsers
)

for harness in "${HARNESSES[@]}"; do
  cmake --build "$BUILD_DIR" --target "$harness" -j"$(nproc)"
  cp "$BUILD_DIR/$harness" "$OUT/$harness"
done

# One seed corpus archive per target. The headers/structures the handshake and security
# harnesses consume are textual, so the handshake seeds are shared and the security harness gets
# a small synthetic seed built from the same vocabulary.
for harness in "${HARNESSES[@]}"; do
  case "$harness" in
    FuzzHttpRequestParser)
      zip -j "$OUT/${harness}_seed_corpus.zip" "$SRC/jspronet/fuzz/corpus"/http-*.bin > /dev/null
      ;;
    FuzzWebSocketHandshake)
      zip -j "$OUT/${harness}_seed_corpus.zip" "$SRC/jspronet/fuzz/corpus"/ws-handshake-*.bin > /dev/null
      ;;
    FuzzWebSocketProtocol)
      zip -j "$OUT/${harness}_seed_corpus.zip" "$SRC/jspronet/fuzz/corpus"/ws-frame-*.bin > /dev/null
      ;;
    FuzzSecurityParsers)
      mkdir -p "$WORK/seed-security"
      printf '%s\n' \
        'GET /path?token=secret HTTP/1.1' \
        '127.0.0.1' \
        'Host: fuzz.example' \
        'Origin: https://fuzz.example' \
        'Authorization: Bearer token' \
        'X-JSProNet-Auth: token' \
        'X-Forwarded-For: 127.0.0.1' > "$WORK/seed-security/seed.txt"
      zip -j "$OUT/${harness}_seed_corpus.zip" "$WORK/seed-security/seed.txt" > /dev/null
      ;;
  esac
done
