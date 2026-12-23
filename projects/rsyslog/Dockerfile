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
RUN apt-get update && apt-get install -y autoconf autoconf-archive automake libtool pkg-config bison flex python3 patchelf zip
RUN git clone --depth 1 https://github.com/madler/zlib $SRC/zlib
RUN git clone --depth 1 https://github.com/facebook/zstd $SRC/zstd
RUN git clone --depth 1 https://github.com/rsyslog/libestr $SRC/libestr
RUN git clone --depth 1 https://github.com/rsyslog/libfastjson $SRC/libfastjson
RUN git clone --depth 1 https://github.com/rsyslog/rsyslog $SRC/rsyslog
WORKDIR $SRC/rsyslog
COPY build.sh $SRC/
