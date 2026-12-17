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

cd $SRC/phosphor-host-ipmid

# Upstream uses std::from_chars in include/ipmid/utils.hpp without including
# <charconv>, which fails under libc++.
if ! grep -q '#include <charconv>' include/ipmid/utils.hpp; then
    sed -i '/#include <chrono>/i #include <charconv>' include/ipmid/utils.hpp
fi

COMMON_FLAGS=(
    -std=c++23
    -DFMT_HEADER_ONLY
    -DBOOST_ERROR_CODE_HEADER_ONLY
    -DBOOST_SYSTEM_NO_DEPRECATED
    -DBOOST_COROUTINES_NO_DEPRECATION_WARNING
    -DBOOST_ASIO_DISABLE_THREADS
    -DBOOST_ALL_NO_LIB
    -Wno-error
    -Wno-missing-field-initializers
    -Wno-non-virtual-dtor
    -I$SRC/phosphor-host-ipmid
    -I$SRC/phosphor-host-ipmid/include
    -I$SRC/phosphor-host-ipmid/user_channel
    -I/usr/local/include
)

OBJ_DIR=$WORK/ipmid_objs
mkdir -p "$OBJ_DIR"

compile_obj() {
    local src="$1"
    local name="$2"
    $CXX $CXXFLAGS "${COMMON_FLAGS[@]}" -c "$src" -o "$OBJ_DIR/${name}.o"
}

# Shared no-op lg2 logger stub (avoids phosphor-dbus-interfaces static init).
compile_obj "$SRC/lg2_stub.cpp" "lg2_stub"

# Upstream translation units under test.
compile_obj "$SRC/phosphor-host-ipmid/ipmi_fru_info_area.cpp" "ipmi_fru_info_area"
compile_obj "$SRC/phosphor-host-ipmid/dbus-sdr/sensorutils.cpp" "sensorutils"
compile_obj "$SRC/phosphor-host-ipmid/libipmid/entity_map_json.cpp" "entity_map_json"
compile_obj "$SRC/phosphor-host-ipmid/sys_info_param.cpp" "sys_info_param"
compile_obj "$SRC/phosphor-host-ipmid/user_channel/cipher_mgmt.cpp" "cipher_mgmt"
compile_obj "$SRC/phosphor-host-ipmid/transport/serialbridge/serialcmd.cpp" "serialcmd"

# 1. Existing target: IPMI message Payload pack/unpack + Handler/Filter dispatch.
$CXX $CXXFLAGS "${COMMON_FLAGS[@]}" \
    "$SRC/fuzz_payload_unpack.cpp" \
    "$OBJ_DIR/lg2_stub.o" \
    -o "$OUT/fuzz_payload_unpack" \
    -lcrypto $LIB_FUZZING_ENGINE

# 2. Existing target: FRU inventory info area builder.
$CXX $CXXFLAGS "${COMMON_FLAGS[@]}" \
    "$SRC/fuzz_fru_area.cpp" \
    "$OBJ_DIR/ipmi_fru_info_area.o" \
    "$OBJ_DIR/lg2_stub.o" \
    -o "$OUT/fuzz_fru_area" \
    $LIB_FUZZING_ENGINE

# 3. Existing target: IPMI SDR sensor attribute & value scaling.
$CXX $CXXFLAGS "${COMMON_FLAGS[@]}" \
    "$SRC/fuzz_sensor_utils.cpp" \
    "$OBJ_DIR/sensorutils.o" \
    "$OBJ_DIR/lg2_stub.o" \
    -o "$OUT/fuzz_sensor_utils" \
    $LIB_FUZZING_ENGINE

# 4. New target: Serial bridge IPMI packet framing, unescaping, and checksums.
$CXX $CXXFLAGS "${COMMON_FLAGS[@]}" \
    "$SRC/fuzz_serialbridge.cpp" \
    "$OBJ_DIR/serialcmd.o" \
    "$OBJ_DIR/lg2_stub.o" \
    -o "$OUT/fuzz_serialbridge" \
    -lsystemd $LIB_FUZZING_ENGINE

# 5. New target: Entity map JSON parser & SysInfoParamStore.
$CXX $CXXFLAGS "${COMMON_FLAGS[@]}" \
    "$SRC/fuzz_entity_map.cpp" \
    "$OBJ_DIR/entity_map_json.o" \
    "$OBJ_DIR/sys_info_param.o" \
    "$OBJ_DIR/lg2_stub.o" \
    -o "$OUT/fuzz_entity_map" \
    $LIB_FUZZING_ENGINE

# 6. New target: RMCP+ Cipher suite privilege JSON loader & management.
$CXX $CXXFLAGS "${COMMON_FLAGS[@]}" \
    "$SRC/fuzz_cipher_mgmt.cpp" \
    "$OBJ_DIR/cipher_mgmt.o" \
    "$OBJ_DIR/lg2_stub.o" \
    -o "$OUT/fuzz_cipher_mgmt" \
    $LIB_FUZZING_ENGINE

# Generate deterministic seed corpora and copy dictionaries.
python3 "$SRC/generate_seeds.py" "$OUT"
cp "$SRC/"*.dict "$OUT/"
