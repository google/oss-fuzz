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

cd "${SRC}/microsippy"

# CMake imports CC, CXX, CFLAGS, CXXFLAGS and LDFLAGS on first configure.
cmake -S platforms/posix -B build -DUSIPY_FUZZ=ON
cmake --build build --target usipy_fuzz_sip_recv usipy_fuzz_sip_registrar
cp build/fuzz/usipy_fuzz_sip_recv "${OUT}/fuzz_sip_recv"
cp build/fuzz/usipy_fuzz_sip_registrar "${OUT}/fuzz_sip_registrar"
