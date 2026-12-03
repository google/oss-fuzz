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

FROM gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04
RUN apt-get update && apt-get install -y make autoconf automake libtool wget python-is-python3 lzip libgmp-dev
RUN git clone --depth 1 https://github.com/MozillaSecurity/cryptofuzz
RUN git clone --depth 1 https://github.com/supranational/blst
RUN git clone --depth 1 --branch v2.14 https://github.com/herumi/mcl.git
RUN git clone --depth 1 --branch 3.10.0 https://github.com/randombit/botan.git
RUN git clone https://github.com/mratsim/constantine \
 && git -C constantine checkout --quiet 677b825dde3c6eeb20bf9a6fead3c70ce668e451
RUN wget -q https://archives.boost.io/release/1.84.0/source/boost_1_84_0.tar.bz2
RUN wget -q https://ftp.gnu.org/gnu/gmp/gmp-6.2.1.tar.lz
RUN wget -q https://nim-lang.org/download/nim-2.0.8-linux_x64.tar.xz
RUN wget -q https://nim-lang.org/download/nim-2.0.8-linux_x32.tar.xz
COPY build.sh $SRC/
