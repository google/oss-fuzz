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
FROM gcr.io/oss-fuzz-base/base-builder-jvm:ubuntu-24-04

RUN apt-get update && apt-get install -y openjdk-21-jdk-headless

RUN curl -L https://archive.apache.org/dist/maven/maven-3/3.10.3/binaries/apache-maven-3.10.3-bin.zip -o maven.zip && \
    unzip maven.zip -d $SRC/maven && \
    rm -rf maven.zip

ENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64
ENV MVN $SRC/maven/apache-maven-3.10.3/bin/mvn
ENV PATH="$JAVA_HOME/bin:$PATH"
RUN git clone --depth 1 https://github.com/mybatis/mybatis-3 mybatis-3
COPY *.sh *.java $SRC/
WORKDIR $SRC/mybatis-3
