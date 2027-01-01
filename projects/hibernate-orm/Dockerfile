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

#
# upstream's Gradle build needs JDK 25, the classes still target Java 17
#
RUN apt update && apt install -y openjdk-25-jdk-headless

WORKDIR ${SRC}
#
# clone repository
#
RUN git clone https://github.com/hibernate/hibernate-orm.git

COPY build.sh ${SRC}/
COPY *.java *.xml *.gradle ${SRC}/
WORKDIR ${SRC}/hibernate-orm