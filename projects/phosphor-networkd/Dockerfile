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

RUN apt-get update && apt-get install -y \
    libfmt-dev \
    libnl-3-dev \
    libnl-genl-3-dev \
    pkg-config \
    zip

RUN git clone --depth 1 https://github.com/openbmc/phosphor-networkd.git phosphor-networkd
RUN git clone --depth 1 https://github.com/openbmc/stdplus.git stdplus

COPY build.sh \
    stdplus.patch \
    system_queries_stubs.cpp \
    config_parser_fuzzer.cpp \
    rtnetlink_fuzzer.cpp \
    util_fuzzer.cpp \
    network_manager_fuzzer.cpp \
    ncsi_fuzzer.cpp \
    config_parser_fuzzer.dict \
    generate_seeds.py \
    $SRC/
COPY pnd_shims $SRC/pnd_shims
COPY corpus $SRC/corpus/

WORKDIR $SRC/phosphor-networkd
