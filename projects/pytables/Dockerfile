#!/usr/bin/python3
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
##########################################################################
FROM gcr.io/oss-fuzz-base/base-builder-python:ubuntu-24-04
RUN apt-get update && apt-get install -y pkg-config libblosc-dev libbz2-dev liblzo2-dev \
                       liblzma-dev liblz4-dev libz-dev
RUN pip3 install --upgrade pip && pip3 install cython packaging python-lzo blosc2
RUN git clone https://github.com/pytables/pytables pytables
COPY *.sh *py $SRC/
WORKDIR $SRC/pytables
