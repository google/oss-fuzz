#!/bin/bash -eu
# Copyright 2021 Google LLC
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

# Print date to embed it into build logs
date

cd $SRC/bitcoin-core/

# Build dependencies
# This will also force static builds
if [ "$ARCHITECTURE" = "i386" ]; then
  export BUILD_TRIPLET="i386-linux-gnu"
else
  export BUILD_TRIPLET="x86_64-pc-linux-gnu"
fi


export CFLAGS="$CFLAGS -flto=full"
export CXXFLAGS="$CXXFLAGS -flto=full"
# Use lld to workaround <module> referenced in <section> of /tmp/lto-llvm-*.o: defined in discarded section
export LDFLAGS="-fuse-ld=lld -flto=full"

export CPPFLAGS="-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_DEBUG -DBOOST_MULTI_INDEX_ENABLE_SAFE_MODE"

(
  cd depends
  sed -i --regexp-extended '/.*rm -rf .*extract_dir.*/d' ./funcs.mk  # Keep extracted source
  # Prevent Cap'n Proto from building its own OSS-Fuzz target.
  unset LIB_FUZZING_ENGINE
  make HOST=$BUILD_TRIPLET DEBUG=1 NO_QT=1 NO_ZMQ=1 NO_USDT=1 \
       build_CC=gcc-10 build_CXX=g++-10 \
       AR=llvm-ar NM=llvm-nm RANLIB=llvm-ranlib STRIP=llvm-strip \
       -j$(nproc)
)

# Build the fuzz targets

sed -i "s|PROVIDE_FUZZ_MAIN_FUNCTION|NEVER_PROVIDE_MAIN_FOR_OSS_FUZZ|g" "./src/test/fuzz/util/CMakeLists.txt"

# OSS-Fuzz will provide CC, CXX, etc. So only set:
# * -DBUILD_FOR_FUZZING=ON, see https://github.com/bitcoin/bitcoin/blob/master/doc/fuzzing.md
# * --toolchain, see https://github.com/bitcoin/bitcoin/blob/master/depends/README.md
EXTRA_BUILD_OPTIONS=
if [ "${SANITIZER:-}" = "memory" ]; then
  # _FORTIFY_SOURCE is not compatible with MSAN.
  EXTRA_BUILD_OPTIONS="-DAPPEND_CPPFLAGS='-U_FORTIFY_SOURCE'"

  # Uninstrumented libFuzzer main() passes pointers to its stack-local argc/argv
  # into MSan-instrumented LLVMFuzzerInitialize(). Under glibc 2.39, that stack
  # region can reuse bytes poisoned by __sanitizer_dtor_callback_fields during
  # static C++ initialization, causing a false positive in SetArgs()
  # (ref https://github.com/bitcoin/bitcoin/pull/33666).
  # TODO: Move this patch upstream to bitcoin/bitcoin src/test/fuzz/fuzz.cpp.
  python3 - "./src/test/fuzz/fuzz.cpp" << 'PYEOF'
import pathlib
import re
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding='utf-8')
if '__msan_unpoison' not in text and 'msan_interface.h' not in text:
  pattern = re.compile(
      r'(extern\s+"C"\s+[^{;]*?\bLLVMFuzzerInitialize\s*\(\s*'
      r'int\s*\*\s*(\w+)\s*,\s*char\s*\*\*\*\s*(\w+)\s*\)\s*\{\s*\n)'
  )
  match = pattern.search(text)
  if not match:
    raise SystemExit(
        f'Expected LLVMFuzzerInitialize signature not found in {path}'
    )
  header = (
      '#if defined(__has_feature)\n'
      '#if __has_feature(memory_sanitizer)\n'
      '#include <sanitizer/msan_interface.h>\n'
      '#endif\n'
      '#endif\n'
  )
  argc_var, argv_var = match.group(2), match.group(3)
  unpoison_block = (
      '#if defined(__has_feature)\n'
      '#if __has_feature(memory_sanitizer)\n'
      f'    if ({argc_var}) {{\n'
      f'        __msan_unpoison({argc_var}, sizeof(*{argc_var}));\n'
      '    }\n'
      f'    if ({argv_var}) {{\n'
      f'        __msan_unpoison({argv_var}, sizeof(*{argv_var}));\n'
      '    }\n'
      f'    if ({argc_var} && {argv_var} && *{argv_var} && *{argc_var} >= 0) {{\n'
      f'        __msan_unpoison(*{argv_var}, (static_cast<size_t>(*{argc_var}) + 1) * sizeof(char*));\n'
      f'        for (int i = 0; i < *{argc_var}; ++i) {{\n'
      f'            if ((*{argv_var})[i]) {{\n'
      f'                __msan_unpoison_string((*{argv_var})[i]);\n'
      '            }\n'
      '        }\n'
      '    }\n'
      '#endif\n'
      '#endif\n'
  )
  replacement = header + match.group(1) + unpoison_block
  text = text[:match.start()] + replacement + text[match.end():]
  path.write_text(text, encoding='utf-8')
PYEOF
fi

cmake -B build_fuzz \
  --toolchain depends/${BUILD_TRIPLET}/toolchain.cmake \
  `# Setting these flags to an empty string ensures that the flags set by an OSS-Fuzz environment remain unaltered` \
  -DCMAKE_C_FLAGS_RELWITHDEBINFO="" \
  -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="" \
  -DBUILD_FOR_FUZZING=ON \
  -DFUZZ_LIBS="$LIB_FUZZING_ENGINE" \
  $EXTRA_BUILD_OPTIONS

cmake --build build_fuzz -j$(nproc)

WRITE_ALL_FUZZ_TARGETS_AND_ABORT="/tmp/a" "./build_fuzz/bin/fuzz" || true
readarray FUZZ_TARGETS < "/tmp/a"
if [ -n "${OSS_FUZZ_CI-}" ]; then
  # When running in CI, check the first targets only to save time and disk space
  FUZZ_TARGETS=( ${FUZZ_TARGETS[@]:0:2} )
fi

# OSS-Fuzz requires a separate and self-contained binary for each fuzz target.
# To inject the fuzz target name in the finished binary, compile the fuzz
# executable with a "magic string" as the name of the fuzz target.
#
# An alternative to mocking the string in the finished binary would be to
# replace the string in the source code and re-invoke 'cmake --build'. This is slower,
# so use the hack.
export MAGIC_STR="b5813eee2abc9d3358151f298b75a72264ffa119d2f71ae7fefa15c4b70b4bc5b38e87e3107a730f25891ea428b2b4fabe7a84f5bfa73c79e0479e085e4ff157"
sed -i "s|std::getenv(\"FUZZ\")|\"$MAGIC_STR\"|g" "./src/test/fuzz/fuzz.cpp"
cmake --build build_fuzz -j$(nproc)

# Replace the magic string with the actual name of each fuzz target
for fuzz_target in ${FUZZ_TARGETS[@]}; do
  df --human-readable ./src
  python3 -c "c_str_target=b\"${fuzz_target}\x00\";c_str_magic=b\"$MAGIC_STR\";dat=open('./build_fuzz/bin/fuzz','rb').read();dat=dat.replace(c_str_magic, c_str_target+c_str_magic[len(c_str_target):]);open(\"$OUT/$fuzz_target\",'wb').write(dat)"

  chmod +x "$OUT/$fuzz_target"
  (
    cd assets/fuzz_corpora
    if [ -d "$fuzz_target" ]; then
      zip --recurse-paths --quiet --junk-paths "$OUT/${fuzz_target}_seed_corpus.zip" "${fuzz_target}"
    fi
  )
done

cp assets/fuzz_dicts/*.dict $OUT/
