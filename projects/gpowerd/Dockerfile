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

FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04

# Install build dependencies (cmake is pre-installed in base-builder)
RUN apt-get update && apt-get install -y \
    libssl-dev \
    libboost-dev \
    ninja-build \
    nlohmann-json3-dev \
    pkg-config

# Clone Abseil-CPP (20250814.2 LTS with MutexLock(Mutex&) / try_lock) and Protobuf v33.6 (native Edition 2023/2024)
RUN git clone --depth 1 -b 20250814.2 https://github.com/abseil/abseil-cpp.git $SRC/abseil-cpp && \
    git clone --depth 1 -b v33.6 https://github.com/protocolbuffers/protobuf.git $SRC/protobuf

# Pre-build uninstrumented host protoc once so build.sh only builds instrumented runtime libs
RUN cmake -S $SRC/abseil-cpp -B /tmp/absl_host -G Ninja \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_CXX_STANDARD=20 \
      -DABSL_PROPAGATE_CXX_STD=ON \
      -DBUILD_TESTING=OFF \
      -DCMAKE_INSTALL_PREFIX=/opt/protoc_host && \
    cmake --build /tmp/absl_host --target install && \
    cmake -S $SRC/protobuf -B /tmp/pb_host -G Ninja \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_CXX_STANDARD=20 \
      -Dprotobuf_BUILD_TESTS=OFF \
      -Dprotobuf_ABSL_PROVIDER=package \
      -DCMAKE_PREFIX_PATH=/opt/protoc_host \
      -DCMAKE_INSTALL_PREFIX=/opt/protoc_host && \
    cmake --build /tmp/pb_host --target install && \
    rm -rf /tmp/absl_host /tmp/pb_host

# Clone gPowerD
RUN git clone --depth 1 https://gbmc.googlesource.com/gPowerD gpowerd

WORKDIR $SRC/gpowerd

COPY build.sh generate_seeds.py gpowerd.dict fuzz_common.h *_fuzzer.cc $SRC/
COPY gpowerd_shims $SRC/gpowerd_shims
