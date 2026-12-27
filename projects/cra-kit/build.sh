#!/bin/bash -eu
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################
# OSS-Fuzz build script for cra-kit.
# Builds three libFuzzer targets into $OUT and zips their seed corpora.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ -n "${SRC:-}" ] && [ -d "$SRC/cra-kit" ]; then
  cd "$SRC/cra-kit"
else
  cd "$ROOT"
fi

OUT="${OUT:-$PWD/out}"
mkdir -p "$OUT"

CC="${CC:-clang}"
CXX="${CXX:-clang++}"
CFLAGS="${CFLAGS:--g -O1}"
CXXFLAGS="${CXXFLAGS:-$CFLAGS}"
LIB_FUZZING_ENGINE="${LIB_FUZZING_ENGINE:--fsanitize=fuzzer}"
OBJDIR="$(mktemp -d)"
trap 'rm -rf "$OBJDIR"' EXIT

INCLUDES="-Isrc -Ivendor/monocypher -Ivendor/pqclean/ml-dsa-65 \
  -Ivendor/pqclean/common -Ivendor/hash-sigs -Ivendor/xmss -Ivendor/pkcs11"

build_target() {
  local name="$1"
  shift
  local objs=()
  local src obj
  for src in "$@"; do
    obj="$OBJDIR/${name}_$(printf '%s' "$src" | tr '/.' '__').o"
    # shellcheck disable=SC2086
    $CC $CFLAGS $INCLUDES -c "$src" -o "$obj"
    objs+=("$obj")
  done
  # shellcheck disable=SC2086
  $CXX $CXXFLAGS "${objs[@]}" $LIB_FUZZING_ENGINE -o "$OUT/$name"
}

build_target fuzz_map \
  tests/fuzz_map.c \
  src/map_gnu.c src/map_arm.c src/map_iar.c src/map_other.c

build_target fuzz_vuln \
  tests/fuzz_vuln.c \
  src/vuln.c src/util.c

SIG_SOURCES="
  tests/fuzz_sig.c
  src/keys.c src/ed25519.c src/mldsa.c src/stateful.c src/pkcs11_provider.c
  src/crypto.c src/util.c
  vendor/monocypher/monocypher.c vendor/monocypher/monocypher-ed25519.c
  vendor/pqclean/ml-dsa-65/ntt.c vendor/pqclean/ml-dsa-65/packing.c
  vendor/pqclean/ml-dsa-65/poly.c vendor/pqclean/ml-dsa-65/polyvec.c
  vendor/pqclean/ml-dsa-65/reduce.c vendor/pqclean/ml-dsa-65/rounding.c
  vendor/pqclean/ml-dsa-65/sign.c vendor/pqclean/ml-dsa-65/symmetric-shake.c
  vendor/pqclean/common/fips202.c vendor/pqclean/common/randombytes.c
  vendor/hash-sigs/endian.c vendor/hash-sigs/hash.c vendor/hash-sigs/hss.c
  vendor/hash-sigs/hss_alloc.c vendor/hash-sigs/hss_aux.c
  vendor/hash-sigs/hss_common.c vendor/hash-sigs/hss_compute.c
  vendor/hash-sigs/hss_derive.c vendor/hash-sigs/hss_generate.c
  vendor/hash-sigs/hss_keygen.c vendor/hash-sigs/hss_param.c
  vendor/hash-sigs/hss_reserve.c vendor/hash-sigs/hss_sign.c
  vendor/hash-sigs/hss_sign_inc.c vendor/hash-sigs/hss_thread_single.c
  vendor/hash-sigs/hss_verify.c vendor/hash-sigs/hss_verify_inc.c
  vendor/hash-sigs/hss_zeroize.c vendor/hash-sigs/lm_common.c
  vendor/hash-sigs/lm_ots_common.c vendor/hash-sigs/lm_ots_sign.c
  vendor/hash-sigs/lm_ots_verify.c vendor/hash-sigs/lm_verify.c
  vendor/hash-sigs/sha256.c
  vendor/xmss/params.c vendor/xmss/hash.c vendor/xmss/hash_address.c
  vendor/xmss/randombytes.c vendor/xmss/wots.c vendor/xmss/xmss.c
  vendor/xmss/xmss_core.c vendor/xmss/xmss_commons.c vendor/xmss/utils.c
"
# shellcheck disable=SC2086
build_target fuzz_sig $SIG_SOURCES

for target in map vuln sig; do
  if command -v zip >/dev/null 2>&1; then
    zip -q -j "$OUT/fuzz_${target}_seed_corpus.zip" tests/corpus/$target/*
  fi
done
