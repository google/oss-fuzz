#!/bin/bash -eu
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
################################################################################

# Lucene is compiled for Java 25, which the runner does not have.
export JAVA_HOME="$OUT/open-jdk-25"
mkdir -p $JAVA_HOME
rsync -aL --exclude=*.zip "/usr/lib/jvm/java-25-openjdk-amd64/" "$JAVA_HOME"

# This also builds the jars of the modules that these two depend on.
./gradlew :lucene:analysis:common:jar :lucene:queryparser:jar
LUCENE_VERSION=$(./gradlew properties --no-daemon --console=plain | sed -nr "s/^version:\ (.*)/\1/p")

cp $SRC/lucene/lucene/analysis/common/build/libs/lucene-analysis-common-$LUCENE_VERSION.jar $OUT/lucene-analysis-common.jar
cp $SRC/lucene/lucene/core/build/libs/lucene-core-$LUCENE_VERSION.jar $OUT/lucene-core.jar
cp $SRC/lucene/lucene/facet/build/libs/lucene-facet-$LUCENE_VERSION.jar $OUT/lucene-facet.jar
cp $SRC/lucene/lucene/queries/build/libs/lucene-queries-$LUCENE_VERSION.jar $OUT/lucene-queries.jar
cp $SRC/lucene/lucene/queryparser/build/libs/lucene-queryparser-$LUCENE_VERSION.jar $OUT/lucene-queryparser.jar
cp $SRC/lucene/lucene/sandbox/build/libs/lucene-sandbox-$LUCENE_VERSION.jar $OUT/lucene-sandbox.jar

ALL_JARS="lucene-analysis-common.jar lucene-core.jar lucene-facet.jar lucene-queries.jar lucene-queryparser.jar lucene-sandbox.jar"

# The classpath at build-time includes the project jars in $OUT as well as the
# Jazzer API.
BUILD_CLASSPATH=$(echo $ALL_JARS | xargs printf -- "$OUT/%s:"):$JAZZER_API_PATH

# All .jar and .class files lie in the same directory as the fuzzer at runtime.
RUNTIME_CLASSPATH=$(echo $ALL_JARS | xargs printf -- "\$this_dir/%s:"):\$this_dir

for fuzzer in $(find $SRC -maxdepth 1 -name '*Fuzzer.java'); do
  fuzzer_basename=$(basename -s .java $fuzzer)
  $JAVA_HOME/bin/javac -cp $BUILD_CLASSPATH $fuzzer --release 25
  cp $SRC/[$fuzzer_basename]*.class $OUT/

  # Create an execution wrapper that executes Jazzer with the correct arguments.
  echo "#!/bin/bash
# LLVMFuzzerTestOneInput for fuzzer detection.
this_dir=\$(dirname \"\$0\")
if [[ \"\$@\" =~ (^| )-runs=[0-9]+($| ) ]]; then
  mem_settings='-Xmx1900m:-Xss900k'
else
  mem_settings='-Xmx2048m:-Xss1024k'
fi
JAVA_HOME=\"\$this_dir/open-jdk-25/\" \
LD_LIBRARY_PATH=\"\$this_dir/open-jdk-25/lib/server\":\$this_dir \
\$this_dir/jazzer_driver --agent_path=\$this_dir/jazzer_agent_deploy.jar \
--cp=$RUNTIME_CLASSPATH \
--target_class=$fuzzer_basename \
--jvm_args=\"\$mem_settings\" \
\$@" > $OUT/$fuzzer_basename
  chmod u+x $OUT/$fuzzer_basename
done