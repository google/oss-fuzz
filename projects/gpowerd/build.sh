#!/bin/bash -eu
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

rm -rf "$WORK/abseil_build" "$WORK/abseil_install" \
       "$WORK/protobuf_build" "$WORK/protobuf_install" \
       "$WORK/gen_proto" "$WORK/obj" "$WORK/libgpowerd.a"

# 1. Build instrumented Abseil-CPP
echo "Building Abseil..."
cmake -S "$SRC/abseil-cpp" -B "$WORK/abseil_build" -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DCMAKE_CXX_STANDARD=23 \
  -DABSL_PROPAGATE_CXX_STD=ON \
  -DBUILD_TESTING=OFF \
  -DCMAKE_INSTALL_PREFIX="$WORK/abseil_install"
cmake --build "$WORK/abseil_build" --target install

# 2. Build instrumented Protobuf runtime (using pre-built host protoc)
echo "Building Protobuf runtime..."
cmake -S "$SRC/protobuf" -B "$WORK/protobuf_build" -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DCMAKE_CXX_STANDARD=23 \
  -Dprotobuf_BUILD_TESTS=OFF \
  -Dprotobuf_BUILD_PROTOC_BINARIES=OFF \
  -DWITH_PROTOC=/opt/protoc_host/bin/protoc \
  -Dprotobuf_ABSL_PROVIDER=package \
  -DCMAKE_PREFIX_PATH="$WORK/abseil_install" \
  -DCMAKE_INSTALL_PREFIX="$WORK/protobuf_install"
cmake --build "$WORK/protobuf_build" --target install

# 3. Generate C++ protobuf sources directly from upstream Edition 2023/2024 protos
cd "$SRC/gpowerd"
mkdir -p "$WORK/gen_proto" "$WORK/obj"
/opt/protoc_host/bin/protoc \
  --cpp_out="$WORK/gen_proto" \
  -Iproto \
  -I/opt/protoc_host/include \
  proto/*.proto

COMMON_INCLUDES=(
  "-I$SRC/gpowerd"
  "-I$SRC/gpowerd/bmc"
  "-I$WORK/gen_proto"
  "-I$SRC/gpowerd_shims"
  "-I$WORK/abseil_install/include"
  "-I$WORK/protobuf_install/include"
)

GPOWERD_SRCS=(
  "$WORK"/gen_proto/*.pb.cc
  "$SRC/gpowerd/action_context.cc"
  "$SRC/gpowerd/action_validation.cc"
  "$SRC/gpowerd/callback_manager.cc"
  "$SRC/gpowerd/condition.cc"
  "$SRC/gpowerd/convert_proto.cc"
  "$SRC/gpowerd/daemon_context.cc"
  "$SRC/gpowerd/disruption_manager.cc"
  "$SRC/gpowerd/flight_record.cc"
  "$SRC/gpowerd/monitor_task_runner.cc"
  "$SRC/gpowerd/parse_text_proto.cc"
  "$SRC/gpowerd/service_impl.cc"
  "$SRC/gpowerd/state_merge.cc"
  "$SRC/gpowerd/worker_pool.cc"
  "$SRC/gpowerd/bmc/worker_pool_thread.cc"
  "$SRC/gpowerd/bmc/peripheral_action.cc"
  "$SRC/gpowerd/bmc/redfish_client.cc"
  "$SRC/gpowerd/bmc/register_actions_bmc.cc"
)

# 4. Compile gPowerD library sources once into libgpowerd.a
echo "Compiling gPowerD library..."
PIDS=()
for src in "${GPOWERD_SRCS[@]}"; do
  base=$(basename "$src" .cc)
  dir=$(basename "$(dirname "$src")")
  obj="$WORK/obj/${dir}_${base}.o"
  $CXX $CXXFLAGS -std=c++23 -DNDEBUG "${COMMON_INCLUDES[@]}" -c "$src" -o "$obj" &
  PIDS+=($!)
done
for pid in "${PIDS[@]}"; do
  wait "$pid"
done
ar rcs "$WORK/libgpowerd.a" "$WORK"/obj/*.o

OPENSSL_FLAGS=$(pkg-config --cflags --libs openssl)

# 5. Compile and link each fuzzer target
for f in "$SRC"/*_fuzzer.cc; do
  name=$(basename "$f" .cc)
  echo "Building $name..."
  $CXX $CXXFLAGS -std=c++23 -DNDEBUG \
    "${COMMON_INCLUDES[@]}" \
    "-I$SRC" \
    "$f" \
    "$WORK/libgpowerd.a" \
    -o "$OUT/$name" \
    $LIB_FUZZING_ENGINE \
    -Wl,--start-group \
    "$WORK/protobuf_install/lib/libprotobuf.a" \
    "$WORK"/protobuf_install/lib/libutf8_*.a \
    "$WORK"/abseil_install/lib/libabsl_*.a \
    -Wl,--end-group \
    $OPENSSL_FLAGS \
    -lpthread
  cp "$SRC/gpowerd.dict" "$OUT/${name}.dict"
done

# 6. Generate structured seed corpora
python3 "$SRC/generate_seeds.py" "$OUT"
