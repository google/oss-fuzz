#!/bin/bash -eu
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

export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64
MAVEN_ARGS="-Djavac.src.version=15 -Djavac.target.version=15 -DskipTests"
$MVN package org.apache.maven.plugins:maven-dependency-plugin:3.6.1:copy -Dartifact=org.osgi:org.osgi.core:6.0.0 -DoutputDirectory=. $MAVEN_ARGS -Pstaging
CURRENT_VERSION=$($MVN org.apache.maven.plugins:maven-help-plugin:3.2.0:evaluate \
 -Dexpression=project.version -q -DforceStdout)

cp "core-server/target/jersey-server-$CURRENT_VERSION.jar" "$OUT/jersey-server.jar"
cp "core-common/target/jersey-common-$CURRENT_VERSION.jar" "$OUT/jersey-common.jar"
cp "core-client/target/jersey-client-$CURRENT_VERSION.jar" "$OUT/jersey-client.jar"
cp "org.osgi.core-6.0.0.jar" "$OUT/org.osgi.core.jar"

# Copy Jakarta WS RS API jar for compilation
find . -path "*/jakarta.ws.rs-api*.jar" -not -name "*sources*" | head -1 | xargs -I{} cp {} "$OUT/jakarta.ws.rs-api.jar"

ALL_JARS="jersey-server.jar jersey-common.jar jersey-client.jar org.osgi.core.jar jakarta.ws.rs-api.jar"

# The classpath at build-time includes the project jars in $OUT as well as the
# Jazzer API.
BUILD_CLASSPATH=$(echo $ALL_JARS | xargs printf -- "$OUT/%s:"):$JAZZER_API_PATH

# All .jar and .class files lie in the same directory as the fuzzer at runtime.
RUNTIME_CLASSPATH=$(echo $ALL_JARS | xargs printf -- "\$this_dir/%s:"):\$this_dir

for fuzzer in $(find $SRC -name '*Fuzzer.java'); do
  fuzzer_basename=$(basename -s .java $fuzzer)
  javac --release 17 -cp $BUILD_CLASSPATH -d $OUT -encoding UTF-8 $fuzzer

  # Create an execution wrapper that executes Jazzer with the correct arguments.
  echo "#!/bin/bash
# LLVMFuzzerTestOneInput for fuzzer detection.
this_dir=\$(dirname \"\$0\")
if [[ \"\$@\" =~ (^| )-runs=[0-9]+($| ) ]]; then
  mem_settings='-Xmx1900m:-Xss900k'
else
  mem_settings='-Xmx2048m:-Xss1024k'
fi
LD_LIBRARY_PATH=\"$JVM_LD_LIBRARY_PATH\":\$this_dir \
\$this_dir/jazzer_driver --agent_path=\$this_dir/jazzer_agent_deploy.jar \
--cp=$RUNTIME_CLASSPATH \
--target_class=$fuzzer_basename \
--jvm_args=\"\$mem_settings\" \
\$@" > $OUT/$fuzzer_basename
  chmod u+x $OUT/$fuzzer_basename
done
