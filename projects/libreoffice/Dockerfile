# Copyright 2016 Google Inc.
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
# enable source repos
RUN sed -i 's/^Types: deb[[:space:]]*$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources
#build requirements
RUN apt-get update && apt-get build-dep -y libreoffice && \
    apt-get install -y lockfile-progs wget yasm locales && \
    locale-gen en_US.UTF-8
#until base image contains a sufficiently new meson > = 0.55.0
RUN apt-get update && apt-get install -y python3-pip && \
    pip3 install meson ninja
#clone source
RUN git clone --depth 1 https://git.libreoffice.org/core libreoffice
WORKDIR libreoffice
RUN ./bin/oss-fuzz-setup.sh
COPY build.sh $SRC/
