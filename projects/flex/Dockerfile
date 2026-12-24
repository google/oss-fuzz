# Copyright 2023 Google LLC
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
RUN apt-get update && apt-get install -y make autoconf automake libtool m4 \
                                         gettext help2man bison autopoint  \
                                         lzip texinfo texlive flex

# Ubuntu 24.04 ships gettext 0.21, but flex requires gettext >= 0.23.
RUN cd /tmp && \
    curl -fsSLO https://ftp.gnu.org/pub/gnu/gettext/gettext-0.23.2.tar.gz && \
    tar xf gettext-0.23.2.tar.gz && \
    cd gettext-0.23.2 && \
    ./configure --prefix=/usr --disable-nls && \
    make -j$(nproc) && \
    make install && \
    rm -rf /tmp/gettext-0.23.2 /tmp/gettext-0.23.2.tar.gz

RUN git clone --depth 1 https://github.com/westes/flex flex
WORKDIR flex
COPY build.sh *.c *.diff *.options $SRC/
