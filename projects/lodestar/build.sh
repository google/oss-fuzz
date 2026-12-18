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

# Zig does not support OSS-Fuzz's sanitizers or coverage flags. Its C backend
# translates each harness to C, so clang can apply them like any C project.
# ReleaseSafe keeps Zig's bounds, overflow and unreachable checks in that C.
fuzz=$SRC/lodestar/test/fuzz
cd "$fuzz"
zig build -Dharness-libs-only=true -Dofmt=c -Doptimize=ReleaseSafe -Dcpu=baseline \
  --prefix "$WORK/zig"
# The coverage report only reads sources copied from $SRC and $WORK.
cp "$(dirname "$(command -v zig)")/lib/zig.h" "$WORK/zig/lib/"

shopt -s nullglob
blst=(zig-pkg/*/src/server.c)
hashtree=(zig-pkg/*/src/hashtree.c)
if (( ${#blst[@]} != 1 || ${#hashtree[@]} != 1 )); then
  echo "Expected one blst and one hashtree source in $fuzz/zig-pkg" >&2
  exit 1
fi
blst=$fuzz/${blst[0]%/src/server.c}
hashtree=$fuzz/${hashtree[0]%/hashtree.c}

# Rebuild the C dependencies with the flags the Zig build uses, plus OSS-Fuzz's.
deps=$WORK/deps
mkdir -p "$deps"
$CC $CFLAGS -fno-builtin -mno-avx -c "$blst/src/server.c" -o "$deps/blst.o"
$CC -c "$blst/build/assembly.S" -o "$deps/blst_assembly.o"
ar rcs "$deps/libblst.a" "$deps/blst.o" "$deps/blst_assembly.o"
hashtree_objects=()
for source in "$hashtree"/{hashtree,sha256_generic}.c; do
  object=$deps/$(basename "$source" .c).o
  $CC $CFLAGS -c "$source" -o "$object"
  hashtree_objects+=("$object")
done
for source in "$hashtree"/sha256_{shani,avx_x16,avx_x8,avx_x4,avx_x1,sse_x1}.S; do
  object=$deps/$(basename "$source" .S).o
  $CC -fno-integrated-as -c "$source" -o "$object"
  hashtree_objects+=("$object")
done
ar rcs "$deps/libhashtree.a" "${hashtree_objects[@]}"

$CC $CFLAGS -c "$SRC/zig_fuzz_driver.c" -o "$WORK/zig_fuzz_driver.o"

targets=()
for source in src/fuzz_*.zig; do
  name=$(basename "$source" .zig)
  targets+=("${name#fuzz_}")
done
printf '%s\n' "${targets[@]}" | xargs -P "$(nproc)" -I{} \
  sh -c '$CC $CFLAGS -c "$WORK/zig/lib/{}.c" -o "$WORK/{}.o"'

cd corpus
for name in "${targets[@]}"; do
  $CXX $CXXFLAGS "$WORK/$name.o" "$WORK/zig_fuzz_driver.o" \
    "$deps/libblst.a" "$deps/libhashtree.a" $LIB_FUZZING_ENGINE -o "$OUT/fuzz-$name"
  corpora=()
  for corpus in "$name-cmin" "$name-initial"; do
    if [[ -d $corpus ]]; then
      corpora+=("$corpus")
    fi
  done
  if (( ${#corpora[@]} > 0 )); then
    zip -q -X -D -r "$OUT/fuzz-${name}_seed_corpus.zip" "${corpora[@]}"
  fi
done
