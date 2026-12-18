#!/bin/bash -eux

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

./autogen.sh --force && ./configure
make

$CC $CFLAGS -c tests/fuzzers/ucl_add_string_fuzzer.c \
  -DHAVE_CONFIG_H -I./src -I./include src/.libs/libucl.a -I./ \
  -o $OUT/ucl_add_string_fuzzer.o

$CXX $CXXFLAGS $LIB_FUZZING_ENGINE $OUT/ucl_add_string_fuzzer.o -DHAVE_CONFIG_H -I./src -I./include src/.libs/libucl.a -I. -o $OUT/ucl_add_string_fuzzer

$CC $CFLAGS -c tests/fuzzers/ucl_msgpack_fuzzer.c \
  -DHAVE_CONFIG_H -I./src -I./include -I./ \
  -o $OUT/ucl_msgpack_fuzzer.o
$CXX $CXXFLAGS $LIB_FUZZING_ENGINE $OUT/ucl_msgpack_fuzzer.o -DHAVE_CONFIG_H -I./src -I./include src/.libs/libucl.a -I. -o $OUT/ucl_msgpack_fuzzer

$CC $CFLAGS -c tests/fuzzers/ucl_emit_roundtrip_fuzzer.c \
  -DHAVE_CONFIG_H -I./src -I./include -I./ \
  -o $OUT/ucl_emit_roundtrip_fuzzer.o
$CXX $CXXFLAGS $LIB_FUZZING_ENGINE $OUT/ucl_emit_roundtrip_fuzzer.o -DHAVE_CONFIG_H -I./src -I./include src/.libs/libucl.a -I. -o $OUT/ucl_emit_roundtrip_fuzzer

$CC $CFLAGS -c tests/fuzzers/ucl_schema_fuzzer.c \
  -DHAVE_CONFIG_H -I./src -I./include -I./ \
  -o $OUT/ucl_schema_fuzzer.o
$CXX $CXXFLAGS $LIB_FUZZING_ENGINE $OUT/ucl_schema_fuzzer.o -DHAVE_CONFIG_H -I./src -I./include src/.libs/libucl.a -I. -o $OUT/ucl_schema_fuzzer

$CC $CFLAGS -c tests/fuzzers/ucl_api_fuzzer.c \
  -DHAVE_CONFIG_H -I./src -I./include -I./ \
  -o $OUT/ucl_api_fuzzer.o
$CXX $CXXFLAGS $LIB_FUZZING_ENGINE $OUT/ucl_api_fuzzer.o -DHAVE_CONFIG_H -I./src -I./include src/.libs/libucl.a -I. -o $OUT/ucl_api_fuzzer

# Live generation of corpus
python3 tests/fuzzers/ucl_schema_seed_corpus.py tests/schema $OUT/ucl_schema_fuzzer_seed_corpus
python3 tests/fuzzers/ucl_api_seed_corpus.py tests/basic $OUT/ucl_api_fuzzer_seed_corpus

# Prepare corpus
zip -jr $OUT/ucl_schema_fuzzer_seed_corpus.zip $OUT/ucl_schema_fuzzer_seed_corpus
zip -jr $OUT/ucl_api_fuzzer_seed_corpus.zip $OUT/ucl_api_fuzzer_seed_corpus
zip -jr $OUT/ucl_emit_roundtrip_fuzzer_seed_corpus.zip tests/basic tests/schema

# Prepare dict
cp tests/fuzzers/*.dict $OUT/

# Prepare options
cp $SRC/*.options $OUT/
