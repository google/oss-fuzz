# Copyright 2017 Google Inc.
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

RUN apt-get update && apt-get install -y ninja-build cmake \
                       flex libc-ares-dev \
                       libglib2.0-dev libgcrypt20-dev wget

RUN wget https://download.gnome.org/sources/libxml2/2.12/libxml2-2.12.10.tar.xz
RUN git clone --depth=1 https://gitlab.com/wireshark/wireshark.git
RUN git clone --depth=1 https://gitlab.com/geraldcombs/wireshark-fuzzdb-mirror.git wireshark-fuzzdb

WORKDIR wireshark
COPY build.sh $SRC/
