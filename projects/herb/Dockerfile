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
RUN apt-get update && apt-get install -y ruby zip
RUN git clone --depth 1 https://github.com/marcoroth/herb $SRC/herb
RUN cd $SRC/herb && \
    set -- $(awk ' \
      /^[A-Z]/ { git = ($0 == "GIT"); remote = revision = "" } \
      /^  remote:/ { remote = $2 } \
      /^  revision:/ { revision = $2 } \
      /^    prism \(/ { \
        if (git) { print remote, revision } else { gsub(/[()]/, "", $2); print "https://github.com/ruby/prism", "v" $2 } \
        exit \
      }' Gemfile.lock) && \
    git init -q vendor/prism && \
    git -C vendor/prism remote add origin "$1" && \
    git -C vendor/prism fetch -q --depth 1 origin "$2" && \
    git -C vendor/prism checkout -q FETCH_HEAD
WORKDIR $SRC/herb
COPY build.sh $SRC/
