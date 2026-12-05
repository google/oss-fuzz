#!/bin/bash -eu
# Copyright 2024 Google LLC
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

export CFLAGS="$CFLAGS -Wno-deprecated-declarations"
export CXXFLAGS="$CXXFLAGS -Wno-deprecated-declarations"
# Run autogen first
cd $SRC/pacemaker
test -e configure && test -e libltdl || ./autogen.sh

# Patch configure to skip the strerror AC_RUN_IFELSE check that fails with sanitizers
# This check tries to run a test program which doesn't work with ASAN
if [ -f configure ]; then
  sed -i 's/as_fn_error $? "strerror() is not C99-compliant" "$LINENO" 5/echo "Assuming strerror is C99-compliant for fuzzing build"/g' configure
fi

# Now run configure if needed, then build
test -e Makefile || ./configure

make -j$(nproc) core

# xml_fuzzer validates and upgrades the input against real schemas, which the
# schema cache reads from disk. Ship the schema tree beside the fuzzers; the
# harness points PCMK_schema_directory at it.
cp -r xml "$OUT/pacemaker-schemas"

for FUZZER_SOURCE in lib/*/fuzzers/*.c; do
  FUZZER="$(basename "$FUZZER_SOURCE" .c)"

  $CC $CFLAGS $LIB_FUZZING_ENGINE -c "$FUZZER_SOURCE"                      \
   -o "${OUT}/${FUZZER}.o"                                                 \
   -I./include -I/usr/local/include/libxml2 -I/usr/include/glib-2.0        \
   -I/usr/lib/x86_64-linux-gnu/glib-2.0/include/

  # Link with CXX for Centipede
  $CXX $CXXFLAGS $LIB_FUZZING_ENGINE                                       \
   "$OUT/${FUZZER}.o" -o "$OUT/${FUZZER}"                                  \
   ./lib/cib/.libs/libcib.a ./lib/pengine/.libs/libpe_rules.a              \
   ./lib/common/.libs/libcrmcommon.a -l:libqb.a                            \
   -l:libxslt.a -l:libxml2.a -l:libglib-2.0.a -l:libuuid.a -l:libicuuc.a   \
   -l:libz.a -l:libbz2.a -l:libpcre2-8.a -lgnutls -lrt -ldl -lc

  # A fuzzer ships its seed corpus as a sibling <name>_corpus directory
  if [ -d "$(dirname "$FUZZER_SOURCE")/${FUZZER}_corpus" ]; then
    zip -j -q "$OUT/${FUZZER}_seed_corpus.zip"                               \
     "$(dirname "$FUZZER_SOURCE")/${FUZZER}_corpus"/*
  fi

  # A fuzzer ships its dictionary as a sibling <name>.dict file
  if [ -f "$(dirname "$FUZZER_SOURCE")/${FUZZER}.dict" ]; then
    cp "$(dirname "$FUZZER_SOURCE")/${FUZZER}.dict" "$OUT/${FUZZER}.dict"
  fi
done
