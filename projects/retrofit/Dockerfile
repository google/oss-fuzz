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

FROM gcr.io/oss-fuzz-base/base-builder-jvm:ubuntu-24-04

RUN apt update && apt install -y openjdk-21-jdk-headless

RUN git clone --depth 1 https://github.com/google/fuzzing
RUN cat fuzzing/dictionaries/http.dict \
      > $SRC/RequestFuzzer.dict

RUN cat fuzzing/dictionaries/url.dict \
      > $SRC/PathTraversalFuzzer.dict

RUN git clone --depth 1 https://github.com/dvyukov/go-fuzz-corpus && \
    zip -q $SRC/RequestFuzzer_seed_corpus.zip go-fuzz-corpus/httpreq/corpus/* && \
    zip -q $SRC/PathTraversalFuzzer_seed_corpus.zip go-fuzz-corpus/url/corpus/*

RUN git clone --depth 1 https://github.com/square/retrofit.git

COPY build.sh $SRC/
COPY *Fuzzer.java $SRC/
COPY build.patch $SRC/retrofit
WORKDIR $SRC/retrofit