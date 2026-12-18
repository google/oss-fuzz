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
RUN apt-get update && apt-get install -y libpam0g-dev libssl-dev
RUN git clone --depth 1 https://github.com/openbmc/pam-ipmi pam-ipmi
COPY build.sh generate_seeds.py \
     pam_ipmi_fuzzer.c pam_ipmi_pwfile_fuzzer.c pam_ipmicheck_fuzzer.c \
     pam_ipmi_fuzzer.dict pam_ipmi_pwfile_fuzzer.dict pam_ipmicheck_fuzzer.dict \
     $SRC/
COPY corpus $SRC/corpus
WORKDIR $SRC/pam-ipmi
