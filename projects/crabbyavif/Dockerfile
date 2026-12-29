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

FROM gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04

RUN apt-get update && \
    apt-get install --no-install-recommends -y \
        libclang-dev \
        nasm && \
    pip3 install --no-cache-dir meson ninja

RUN git clone --depth 1 https://github.com/webmproject/CrabbyAvif.git $SRC/crabbyavif

# Clone AOMediaCodec/av1-avif for additional AVIF seed corpus files, then prune
# it in the same Docker layer to keep the Docker image small:
# - delete non-.avif files,
# - delete files larger than 1 MiB (-size +1048576c, where 'c' means bytes,
#   matching MAX_INPUT_SIZE in the decoder fuzz targets), and
# - remove .git.
RUN git clone --depth 1 https://github.com/AOMediaCodec/av1-avif.git $SRC/av1-avif && \
    find $SRC/av1-avif -type f \( ! -name '*.avif' -o -size +1048576c \) -delete && \
    rm -rf $SRC/av1-avif/.git

WORKDIR $SRC/crabbyavif

COPY build.sh $SRC/
COPY fuzz $SRC/crabbyavif/fuzz
