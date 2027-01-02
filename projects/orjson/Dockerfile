# Copyright 2022 Google LLC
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

FROM gcr.io/oss-fuzz-base/base-builder-python:ubuntu-24-04
RUN apt-get update && apt-get install -y make autoconf automake libtool

RUN python3 -m pip install --upgrade pip numpy

RUN rm -rf /usr/local/bin/cargo

ARG rust_version=nightly
RUN curl https://sh.rustup.rs -sSf | sh -s -- --default-toolchain ${rust_version} --profile minimal -y

ENV PATH="/root/.cargo/bin:${PATH}"

RUN git clone --depth 1 https://github.com/ijl/orjson orjson

WORKDIR orjson
COPY build.sh *.py *.options $SRC/
