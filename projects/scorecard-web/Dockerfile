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

FROM gcr.io/oss-fuzz-base/base-builder-go:ubuntu-24-04
RUN git clone --depth 1 https://github.com/ossf/scorecard-infra

RUN go_version=$(awk '/^go / {print $2}' /src/scorecard-infra/go.mod) && \
    git clone --depth 1 --branch v2 https://github.com/AdamKorcz/go-118-fuzz-build /tmp/go-118-fuzz-build-rebuild && \
    cd /tmp/go-118-fuzz-build-rebuild && \
    GOTOOLCHAIN=go${go_version} go build -o /root/go/bin/go-118-fuzz-build_v2 . && \
    rm -rf /tmp/go-118-fuzz-build-rebuild

COPY build.sh $SRC
WORKDIR $SRC/scorecard-infra/api/app/server
