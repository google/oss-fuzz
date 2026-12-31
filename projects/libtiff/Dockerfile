# Copyright 2018 Google Inc.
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

# Needed tools
RUN apt-get update && \
    apt-get install -y \
    make \
    mercurial \
    autoconf \
    autoconf-archive \
    automake \
    autopoint \
    cmake \
    libtool \
    nasm \
    pkg-config \
    po4a \
    python3-pip \
    python3-setuptools \
    python3-wheel \
    ninja-build \
    libgflags-dev \
    xutils-dev \
    yasm

# Libtiff
RUN git clone --depth 1 https://gitlab.com/libtiff/libtiff

# Google Brotli
RUN git clone --depth 1 https://github.com/google/brotli.git

# Lerc
RUN git clone --depth 1 https://github.com/Esri/lerc

# Libdeflate
RUN git clone --depth 1 https://github.com/ebiggers/libdeflate

# OpenJPEG
RUN git clone --depth 1 https://github.com/uclouvain/openjpeg openjpeg

# WebP
RUN git clone --depth 1 https://github.com/webmproject/libwebp

# Zlib
RUN git clone --depth 1 https://github.com/madler/zlib

# XZ
RUN git clone --depth 1 https://github.com/tukaani-project/xz

# Zstd
RUN git clone --depth 1 https://github.com/facebook/zstd

# libjpeg-turbo
RUN git clone --depth 1 https://github.com/libjpeg-turbo/libjpeg-turbo

# Little-CMS
RUN git clone --depth 1 https://github.com/mm2/Little-CMS

# Libjxl
RUN git clone --depth 1 https://github.com/libjxl/libjxl.git

# Libjxl sub-repositories
# Borrowed from projects/libjxl/Dockerfile
RUN git -C libjxl submodule update --init --recommend-shallow \
  third_party/highway \
  third_party/skcms

# JBIG-kit
RUN git clone https://www.cl.cam.ac.uk/~mgk25/git/jbigkit || \
    git clone --depth 1 https://github.com/bobfriesenhahn/jbigkit.git

ADD https://lcamtuf.coredump.cx/afl/demo/afl_testcases.tgz afl_testcases.tgz
ADD https://raw.githubusercontent.com/google/AFL/debe27037b9444bbf090a0ffbd5d24889bb887ae/dictionaries/tiff.dict tiff.dict
WORKDIR $SRC/libtiff
COPY build.sh run_tests.sh $SRC/
