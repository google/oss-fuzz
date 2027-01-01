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

PROJECT=hive
PROJECT_GROUP_ID=org.apache.hive
PROJECT_ARTIFACT_ID=hive
MAIN_REPOSITORY=https://github.com/apache/hive/

MAVEN_ARGS="-Djavac.src.version=11 -Djavac.target.version=11 -Dmaven.javadoc.skip=true -DskipTests"

function set_project_version_in_fuzz_targets_dependency {
  PROJECT_VERSION=$(cd $PROJECT && $MVN org.apache.maven.plugins:maven-help-plugin:3.2.0:evaluate -Dexpression=project.version -q -DforceStdout)
  FUZZ_TARGET_DEPENDENCIES=":hive-common :hive-serde"
  
  for dependency in $FUZZ_TARGET_DEPENDENCIES; do
    # set dependency project version in fuzz-targets
    (cd fuzz-targets && $MVN versions:use-dep-version -Dincludes=$PROJECT_GROUP_ID$dependency -DdepVersion=$PROJECT_VERSION -DforceVersion=true)
  done

  # the fuzz targets use hadoop-common directly, set the version hive is built with
  HADOOP_VERSION=$(cd $PROJECT && $MVN org.apache.maven.plugins:maven-help-plugin:3.2.0:evaluate -Dexpression=hadoop.version -q -DforceStdout)
  (cd fuzz-targets && $MVN versions:use-dep-version -Dincludes=org.apache.hadoop:hadoop-common -DdepVersion=$HADOOP_VERSION -DforceVersion=true)
}

cd project-parent

# LOCAL_DEV env variable need to be set in local development env
if [[ -v LOCAL_DEV ]]; then
  MVN=mvn

  # checkout latest project version
  git -C $PROJECT pull || git clone $MAIN_REPOSITORY $PROJECT

  set_project_version_in_fuzz_targets_dependency

  #install
  (cd $PROJECT && $MVN install $MAVEN_ARGS)
  mvn -pl fuzz-targets install

else
  # Move seed corpus and dictionary.
  # mv $SRC/{*.zip,*.dict} $OUT

  # Hive's classes need Java 21, which the runner does not have, so ship the JDK.
  mkdir -p $OUT/open-jdk-21
  rsync -aL --exclude=*.zip --exclude 'lib/security/blacklisted.certs' "$JAVA_HOME/" "$OUT/open-jdk-21"

  set_project_version_in_fuzz_targets_dependency

  #install only the modules the fuzzers depend on
  (cd $PROJECT && $MVN install -pl common,serde -am $MAVEN_ARGS -Dmaven.repo.local=$SRC/m2)
  $MVN -pl fuzz-targets install -Dmaven.repo.local=$SRC/m2

  # build classpath
  $MVN -pl fuzz-targets dependency:build-classpath -Dmdep.outputFile=cp.txt -Dmaven.repo.local=$SRC/m2
  # ship only the jars on the runtime classpath, not the whole maven repository
  for jar in $(tr ':' ' ' < fuzz-targets/cp.txt); do
    install -D -m 644 $jar $OUT/m2/${jar#$SRC/m2/}
  done
  cp -r $SRC/project-parent/fuzz-targets/target/test-classes/ $OUT/test-classes
  RUNTIME_CLASSPATH_ABSOLUTE="$(sed "s|$SRC/m2|$OUT/m2|g" fuzz-targets/cp.txt):$OUT/test-classes"
  # replace $OUT with placeholder $this_dir that will be dissolved at runtime
  RUNTIME_CLASSPATH=$(echo $RUNTIME_CLASSPATH_ABSOLUTE | sed "s|$OUT|\$this_dir|g")

  # Hive needs these --add-opens flags on Java 17 and newer, take them from its own list
  ADD_OPENS=$(grep -oE -e '--add-opens=[^" ]+=ALL-UNNAMED' $PROJECT/common/src/java/org/apache/hadoop/hive/common/JavaVersionUtils.java)
  ADD_OPENS=${ADD_OPENS//$'\n'/:}

  for fuzzer in $(find $SRC/project-parent -name '*Fuzzer.java'); do
    fuzzer_basename=$(basename -s .java $fuzzer)

    # Create an execution wrapper for every fuzztarget
    echo "#!/bin/bash
  # LLVMFuzzerTestOneInput comment for fuzzer detection by infrastructure.
  this_dir=\$(dirname \"\$0\")
  if [[ \"\$@\" =~ (^| )-runs=[0-9]+($| ) ]]; then
    mem_settings='-Xmx1900m:-Xss900k'
  else
    mem_settings='-Xmx2048m:-Xss1024k'
  fi
  JAVA_HOME=\"\$this_dir/open-jdk-21\" \
LD_LIBRARY_PATH=\"\$this_dir/open-jdk-21/lib/server\":\$this_dir \
\$this_dir/jazzer_driver --agent_path=\$this_dir/jazzer_agent_deploy.jar \
--cp=$RUNTIME_CLASSPATH \
--target_class=com.example.$fuzzer_basename \
--jvm_args=\"\$mem_settings:$ADD_OPENS\" \
--instrumentation_includes=\"com.**:org.**\" \
\$@" > $OUT/$fuzzer_basename
    chmod u+x $OUT/$fuzzer_basename
  done

fi