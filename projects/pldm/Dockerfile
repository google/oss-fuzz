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

# Install build tools, nlohmann/json headers, and zip for seed corpora
RUN apt-get update && apt-get install -y \
    ninja-build \
    nlohmann-json3-dev \
    zip && \
    pip3 install meson

# Clone libpldm (built in build.sh with sanitizer/coverage instrumentation)
RUN git clone --depth 1 https://github.com/openbmc/libpldm.git $SRC/libpldm

# Clone the main pldm repository
RUN git clone --depth 1 https://gbmc.googlesource.com/pldm/ pldm

WORKDIR $SRC/pldm

COPY pldm_package_parser_fuzzer.cc \
     pldm_package_parser_fuzzer.dict \
     pldm_fru_table_fuzzer.cc \
     generate_seeds.py \
     build.sh $SRC/
COPY pldm_shims/ $SRC/pldm_shims/
