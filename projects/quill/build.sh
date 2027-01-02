#!/bin/bash -eu
# Copyright 2027 Google LLC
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

for source in fuzz/*Fuzzer.cpp; do
  name=$(basename "$source" Fuzzer.cpp)
  $CXX $CXXFLAGS -std=c++17 -Iinclude "$source" $LIB_FUZZING_ENGINE -o "$OUT/FUZZ_$name"
  cp fuzz/fuzz.dict "$OUT/FUZZ_$name.dict"

  if [ -d "fuzz/seeds/$name" ]; then
    zip -qj "$OUT/FUZZ_${name}_seed_corpus.zip" "fuzz/seeds/$name"/*
  fi
done
