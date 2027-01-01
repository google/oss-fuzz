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

find $SRC/spring* -name *.dict -o -name *zip -exec cp {} $OUT/ \;

# Disable build scan publishing for all gradle commands
export GRADLE_OPTS="-Dscan.disabled=true -Dorg.gradle.daemon=false"

# Try to get version from gradle.properties first, fallback to gradlew
CURRENT_VERSION=$(grep -E "^version\s*=" gradle.properties 2>/dev/null | sed 's/version\s*=\s*//')
if [ -z "$CURRENT_VERSION" ]; then
    CURRENT_VERSION=$(timeout 120 ./gradlew properties --console=plain --no-scan --no-daemon -q 2>/dev/null | sed -nr "s/^version:\ (.*)/\1/p")
fi
export CURRENT_VERSION

# Add a shadow jar task to upstream's modules without touching their build files.
cat > $SRC/shadow.gradle <<- EOM
allprojects {
    if (name.startsWith("spring-")) {
        plugins.withId("java-library") {
            apply plugin: "com.gradleup.shadow"
            // Libraries that the harnesses use, but that are not runtime dependencies upstream.
            if (name == "spring-jms") {
                dependencies.add("runtimeOnly", "jakarta.jms:jakarta.jms-api")
            }
            if (name == "spring-websocket") {
                dependencies.add("runtimeOnly", "org.mockito:mockito-core")
            }
        }
    }
}
EOM

MODULES="spring-context spring-core spring-jdbc spring-orm spring-web spring-webmvc spring-test
    spring-tx spring-messaging spring-jms spring-webflux spring-websocket spring-oxm"

./gradlew -I $SRC/shadow.gradle $(printf ":%s:shadowJar " $MODULES) --no-scan --no-daemon
for module in $MODULES; do
    install -v "$module/build/libs/$module-$CURRENT_VERSION-all.jar" "$OUT/$module.jar"
done

ALL_JARS=$(find $OUT -name "spring*.jar" -printf "%f ")

# The classpath at build-time includes the project jars in $OUT as well as the
# Jazzer API.
export BUILD_CLASSPATH=$(echo $ALL_JARS | xargs printf -- "$OUT/%s:"):$JAZZER_API_PATH:$SRC

# All .jar and .class files lie in the same directory as the fuzzer at runtime.
export RUNTIME_CLASSPATH=$(echo $ALL_JARS | xargs printf -- "\$this_dir/%s:"):\$this_dir

function create_fuzz_targets() {
    mkdir -p $SRC/$1
    mkdir -p $OUT/$1
    # Use -d $OUT to place class files (including packaged classes) in the output directory
    javac -cp $BUILD_CLASSPATH -d $OUT --release 17 $(find $SRC/$1/ -name "*.java" -print)

    # Save the original classpath
    local ORIGINAL_CLASSPATH=$RUNTIME_CLASSPATH

    # Overwrite class path for some projects
    if [ $# -eq 2 ]; then
        RUNTIME_CLASSPATH=$2
    fi

    for fuzzer in $SRC/$1/*Fuzzer.java; do
        fuzzer_basename=$(basename -s .java $fuzzer)

        # Add special flags for specific fuzzers
        EXTRA_JAZZER_ARGS=""
        if [ "$fuzzer_basename" = "XStreamMarshallerFuzzer" ]; then
            # Disable UnsafeSanitizer which conflicts with XStream's use of sun.misc.Unsafe
            EXTRA_JAZZER_ARGS="--disabled_hooks=com.code_intelligence.jazzer.sanitizers.UnsafeSanitizer"
        elif [ "$fuzzer_basename" = "JdbcCoreMapperFuzzer" ]; then
            # Disable SSRF sanitizer - XML schema validation requires network access to springframework.org
            EXTRA_JAZZER_ARGS="--disabled_hooks=com.code_intelligence.jazzer.sanitizers.ServerSideRequestForgery"
        fi

        # Create an execution wrapper that executes Jazzer with the correct arguments.
        echo "#!/bin/bash
# LLVMFuzzerTestOneInput for fuzzer detection.
this_dir=\$(dirname \"\$0\")
export JAVA_OPTS=\"-Dorg.apache.commons.logging.Log=org.apache.commons.logging.impl.NoOpLog\"
export LD_LIBRARY_PATH=\"$JVM_LD_LIBRARY_PATH\":\$this_dir
if [[ \"\$@\" =~ (^| )-runs=[0-9]+($| ) ]]; then
    mem_settings='-Xmx1900m:-Xss900k'
else
    mem_settings='-Xmx2048m:-Xss1024k'
fi
\$this_dir/jazzer_driver --agent_path=\$this_dir/jazzer_agent_deploy.jar \\
    --cp=$RUNTIME_CLASSPATH \\
    --target_class=$fuzzer_basename \\
    --instrumentation_includes=org.springframework.** \\
    --jvm_args=\"\$mem_settings:-Dorg.apache.commons.logging.Log=org.apache.commons.logging.impl.NoOpLog\" \\
    $EXTRA_JAZZER_ARGS \\
    \$@" > $OUT/$fuzzer_basename
        chmod u+x $OUT/$fuzzer_basename
    done

    # Restore the original classpath
    RUNTIME_CLASSPATH=$ORIGINAL_CLASSPATH

    # Note: Class files are already in $OUT from javac -d $OUT
}

create_fuzz_targets spring-aop
create_fuzz_targets spring-beans
create_fuzz_targets spring-context
create_fuzz_targets spring-expression
create_fuzz_targets spring-tx
create_fuzz_targets spring-web
create_fuzz_targets spring-jdbc "\$this_dir/spring-jdbc:$RUNTIME_CLASSPATH"
create_fuzz_targets spring-messaging
create_fuzz_targets spring-jms
create_fuzz_targets spring-webflux
create_fuzz_targets spring-oxm
create_fuzz_targets spring-websocket "\$this_dir/spring-websocket.jar:\$this_dir"; # Overwrite class path to avoid logging to stdout

cp $SRC/spring-jdbc/*.xml $OUT/spring-jdbc/
