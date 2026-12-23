#!/bin/bash -eu
# Copyright 2020 Google Inc.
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

sed -i 's/set(CMAKE_CXX_STANDARD 11)/set(CMAKE_CXX_STANDARD 17)/' CMakeLists.txt

mkdir -p build
cd build
cmake -DCMAKE_CXX_COMPILER=$CXX -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
      -DBUILD_SHARED_LIBS=OFF \
      -DJSONCPP_WITH_TESTS=ON \
      -DJSONCPP_WITH_POST_BUILD_UNITTEST=OFF \
      -G "Unix Makefiles" ..
make

# Compile fuzzer.
$CXX $CXXFLAGS -I../include $LIB_FUZZING_ENGINE \
    ../src/test_lib_json/fuzz.cpp -o $OUT/jsoncpp_fuzzer \
    lib/libjsoncpp.a

# Add dictionary.
cp $SRC/jsoncpp/src/test_lib_json/fuzz.dict $OUT/jsoncpp_fuzzer.dict

# Seed corpus from the jsoncpp test data (fuzzers and corpora live upstream).
zip -j $OUT/jsoncpp_fuzzer_seed_corpus.zip $SRC/jsoncpp/test/data/*.json

# Compile legacy Json::Reader fuzzer (source lives upstream).
$CXX $CXXFLAGS -I../include $LIB_FUZZING_ENGINE \
    ../src/test_lib_json/fuzz_legacy_reader.cpp -o $OUT/jsoncpp_legacy_reader_fuzzer \
    lib/libjsoncpp.a

# Shared JSON dictionary (multi-byte tokens traceable to JSON constructs).
cp $SRC/jsoncpp/src/test_lib_json/fuzz.dict $OUT/jsoncpp_legacy_reader_fuzzer.dict

# Compile writer round-trip fuzzer (source lives upstream).
$CXX $CXXFLAGS -I../include $LIB_FUZZING_ENGINE \
    ../src/test_lib_json/fuzz_writer_roundtrip.cpp -o $OUT/jsoncpp_roundtrip_fuzzer \
    lib/libjsoncpp.a

# Shared JSON dictionary (multi-byte tokens traceable to JSON constructs).
cp $SRC/jsoncpp/src/test_lib_json/fuzz.dict $OUT/jsoncpp_roundtrip_fuzzer.dict

# Compile Json::Value API fuzzer (source lives upstream).
$CXX $CXXFLAGS -I../include $LIB_FUZZING_ENGINE \
    ../src/test_lib_json/fuzz_value_api.cpp -o $OUT/jsoncpp_value_fuzzer \
    lib/libjsoncpp.a

if [[ $CFLAGS != *sanitize=memory* ]]; then
# Compile json proto (schema lives in the jsoncpp repository).
rm -rf genfiles && mkdir genfiles && ../LPM/external.protobuf/bin/protoc json.proto --cpp_out=genfiles --proto_path=$SRC/jsoncpp/src/test_lib_json

# Compile LPM fuzzer (sources live in the jsoncpp repository).
$CXX $CXXFLAGS -DNDEBUG -I genfiles -I .. -I ../libprotobuf-mutator/ -I ../LPM/external.protobuf/include -I ../include $LIB_FUZZING_ENGINE \
    ../src/test_lib_json/jsoncpp_fuzz_proto.cc genfiles/json.pb.cc ../src/test_lib_json/json_proto_converter.cc \
    ../LPM/src/libfuzzer/libprotobuf-mutator-libfuzzer.a \
    ../LPM/src/libprotobuf-mutator.a \
    -Wl,--start-group ../LPM/external.protobuf/lib/lib*.a -Wl,--end-group \
    -o  $OUT/jsoncpp_proto_fuzzer \
    lib/libjsoncpp.a
fi
