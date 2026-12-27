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
# Build Mini-XML as a static library and link the fuzzer against it
cd $SRC/mxml
./configure --disable-shared --enable-static
make -j$(nproc) libmxml4.a
$CC $CFLAGS -I. -c $SRC/mxml_fuzzer.c -o mxml_fuzzer.o
$CXX $CXXFLAGS $LIB_FUZZING_ENGINE mxml_fuzzer.o libmxml4.a -lpthread -o $OUT/mxml_fuzzer
cp xml.dict $OUT/mxml_fuzzer.dict
# Seeds: the test document behind each mode prefix (byte 0 = options, byte 1 = SAX stop/wrap)
mkdir -p /tmp/seeds
for mode in 00 01 02 06 0e 16 22; do
    { printf "\x$mode\x05"; cat test.xml; } > /tmp/seeds/test-$mode.xml
done
zip -j -q $OUT/mxml_fuzzer_seed_corpus.zip /tmp/seeds/*
