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

mv $SRC/{*.zip,*.dict} $OUT

export JAVA_HOME="$OUT/open-jdk-17"
mkdir -p $JAVA_HOME
rsync -aL --exclude=*.zip "/usr/lib/jvm/java-17-openjdk-amd64/" "$JAVA_HOME"

CURRENT_VERSION=$(sed -n "s/^version=//p" gradle.properties)

# build spring-boot, which targets Java 17 but compiles with JDK 25
JAVA_HOME=/usr/lib/jvm/java-25-openjdk-amd64 ./gradlew --no-daemon --no-scan --no-build-cache \
  :core:spring-boot:jar \
  :configuration-metadata:spring-boot-configuration-metadata:jar \
  :configuration-metadata:spring-boot-configuration-processor:jar \
  :module:spring-boot-cloudfoundry:jar
cp "core/spring-boot/build/libs/spring-boot-$CURRENT_VERSION.jar" "$OUT/spring-boot.jar"
cp "configuration-metadata/spring-boot-configuration-processor/build/libs/spring-boot-configuration-processor-$CURRENT_VERSION.jar" "$OUT/spring-boot-configure-processor.jar"
cp "configuration-metadata/spring-boot-configuration-metadata/build/libs/spring-boot-configuration-metadata-$CURRENT_VERSION.jar" "$OUT/spring-boot-configuration-metadata.jar"
cp "module/spring-boot-cloudfoundry/build/libs/spring-boot-cloudfoundry-$CURRENT_VERSION.jar" "$OUT/spring-boot-cloudfoundry.jar"

# Spring core and web
CURRENT_VERSION=$(sed -n "s/^version=//p" spring-framework/gradle.properties)
(cd spring-framework && JAVA_HOME=/usr/lib/jvm/java-25-openjdk-amd64 ./gradlew --no-daemon --no-scan --no-build-cache :spring-core:jar :spring-web:jar)
cp "spring-framework/spring-core/build/libs/spring-core-$CURRENT_VERSION.jar" "$OUT/spring-core.jar"
cp "spring-framework/spring-web/build/libs/spring-web-$CURRENT_VERSION.jar" "$OUT/spring-web.jar"

# No third-party jars: with Jackson or Gson here, TokenFuzzer would not reach BasicJsonParser.
ALL_JARS="spring-boot.jar spring-core.jar spring-web.jar spring-boot-configure-processor.jar spring-boot-configuration-metadata.jar spring-boot-cloudfoundry.jar"

# The classpath at build-time includes the project jars in $OUT as well as the
# Jazzer API.
BUILD_CLASSPATH=$(echo $ALL_JARS | xargs printf -- "$OUT/%s:"):$JAZZER_API_PATH

# All .jar and .class files lie in the same directory as the fuzzer at runtime.
RUNTIME_CLASSPATH=$(echo $ALL_JARS | xargs printf -- "\$this_dir/%s:"):\$this_dir

for fuzzer in $(find $SRC -name '*Fuzzer.java'); do
  fuzzer_basename=$(basename -s .java $fuzzer)
  javac -cp $BUILD_CLASSPATH $fuzzer --release 17
  cp $SRC/$fuzzer_basename.class $OUT/

  # Create an execution wrapper that executes Jazzer with the correct arguments.
  echo "#!/bin/bash
# LLVMFuzzerTestOneInput for fuzzer detection.
this_dir=\$(dirname \"\$0\")
if [[ \"\$@\" =~ (^| )-runs=[0-9]+($| ) ]]; then
  mem_settings='-Xmx1900m:-Xss900k'
else
  mem_settings='-Xmx2048m:-Xss1024k'
fi
JAVA_HOME=\"\$this_dir/open-jdk-17/\" \
LD_LIBRARY_PATH=\"\$this_dir/open-jdk-17/lib/server\":\$this_dir \
\$this_dir/jazzer_driver --agent_path=\$this_dir/jazzer_agent_deploy.jar \
--cp=$RUNTIME_CLASSPATH \
--target_class=$fuzzer_basename \
--jvm_args=\"\$mem_settings\" \
\$@" > $OUT/$fuzzer_basename
  chmod u+x $OUT/$fuzzer_basename
done
