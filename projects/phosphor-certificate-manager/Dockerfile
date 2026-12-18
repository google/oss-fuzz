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
    libssl-dev \
    libcli11-dev \
    openssl \
    zip

RUN git clone --depth 1 https://github.com/openbmc/phosphor-certificate-manager.git phosphor-certificate-manager

COPY build.sh \
    parse_cert_fuzzer.cpp \
    cert_manager_fuzzer.cpp \
    csr_and_ca_fuzzer.cpp \
    generate_seeds.py \
    certs.dict \
    $SRC/
COPY pcm_shims $SRC/pcm_shims
COPY corpus $SRC/corpus/

WORKDIR $SRC/phosphor-certificate-manager
