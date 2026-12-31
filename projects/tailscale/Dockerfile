# Copyright 2021 Google LLC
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

# The Go version is intentionally not pinned here. tailscale's go.mod (`go`
# directive) is the single source of truth; GOTOOLCHAIN=auto fetches a matching
# toolchain at build time if the base image's bundled Go is older, and
# fuzz/oss-fuzz.sh copies it to a writable dir so go-118-fuzz-build_v2 can
# overlay its testing/fuzz.go. Bumping Go = editing go.mod in the tailscale repo;
# this Dockerfile stays untouched.

RUN git clone --depth 1 https://github.com/tailscale/tailscale

COPY build.sh $SRC/
WORKDIR $SRC/tailscale
