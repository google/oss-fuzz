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
#
# Regression test for the llamacpp project. Builds and runs llama.cpp's own
# self-contained GGUF unit test (tests/test-gguf.cpp), which round-trips
# generated GGUF files and exercises the parser's bounds checks. Exits non-zero
# if the test fails, so a candidate patch that breaks GGUF handling is rejected.

cd "${SRC:-/src}/llama.cpp"

# Keep the test build separate from the fuzzing build so neither clobbers the
# other. Tests only; no server/examples/tools/curl needed here.
cmake -S . -B build-tests \
    -DLLAMA_BUILD_TESTS=ON \
    -DLLAMA_BUILD_EXAMPLES=OFF \
    -DLLAMA_BUILD_TOOLS=OFF \
    -DLLAMA_BUILD_SERVER=OFF \
    -DLLAMA_CURL=OFF \
    -DBUILD_SHARED_LIBS=OFF \
    -DGGML_NO_OPENMP=1 \
    -DCMAKE_BUILD_TYPE=Release

cmake --build build-tests -j"$(nproc)" --target test-gguf

cd build-tests
ctest --output-on-failure -R '^test-gguf$'
