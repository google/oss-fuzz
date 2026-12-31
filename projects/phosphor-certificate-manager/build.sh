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

SRC_DIR=$SRC/phosphor-certificate-manager
BUILD_DIR=$WORK/build
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

# Generate config.h from upstream config.h.in (matching meson.options defaults).
sed \
    -e 's|@authority_limit@|10|g' \
    -e 's|@authorities_list_name@|trust_bundle|g' \
    -e 's|@staging_dir@|/tmp/pcm-staging|g' \
    -e 's|@allow_expired@|true|g' \
    "$SRC_DIR/config.h.in" > "$BUILD_DIR/config.h"

# Add an ODR-safe friend declaration so csr_and_ca_fuzzer can exercise
# Manager::generateCSRHelper() directly in-process without fork().
if ! grep -q 'friend struct CsrFuzzAccessor;' "$SRC_DIR/certs_manager.hpp"; then
    sed -i '0,/^  private:/s//  public:\n    friend struct CsrFuzzAccessor;\n  private:/' \
        "$SRC_DIR/certs_manager.hpp"
fi

COMMON_INCLUDES=(
    -I"$BUILD_DIR"
    -I"$SRC/pcm_shims"
    -I"$SRC_DIR"
    -I"$SRC_DIR/bmc-vmi-ca"
)

COMPILE_FLAGS=(
    $CXXFLAGS
    -std=c++23
    "${COMMON_INCLUDES[@]}"
)

compile_obj() {
    local src="$1"
    local obj="$BUILD_DIR/$(basename "${src%.*}").o"
    $CXX "${COMPILE_FLAGS[@]}" -c "$src" -o "$obj"
}

compile_obj "$SRC_DIR/x509_utils.cpp"
compile_obj "$SRC_DIR/certificate.cpp"
compile_obj "$SRC_DIR/certs_manager.cpp"
compile_obj "$SRC_DIR/csr.cpp"
compile_obj "$SRC_DIR/watch.cpp"
compile_obj "$SRC_DIR/argument.cpp"
compile_obj "$SRC_DIR/bmc-vmi-ca/ca_cert_entry.cpp"
compile_obj "$SRC_DIR/bmc-vmi-ca/ca_certs_manager.cpp"

# Target 1: parse_cert_fuzzer (preserved name, expanded x509_utils coverage).
$CXX "${COMPILE_FLAGS[@]}" \
    "$SRC/parse_cert_fuzzer.cpp" \
    "$BUILD_DIR/x509_utils.o" \
    -o "$OUT/parse_cert_fuzzer" \
    -lssl -lcrypto $LIB_FUZZING_ENGINE

# Target 2: cert_manager_fuzzer (Manager + Certificate + Watch lifecycle).
$CXX "${COMPILE_FLAGS[@]}" \
    "$SRC/cert_manager_fuzzer.cpp" \
    "$BUILD_DIR/x509_utils.o" \
    "$BUILD_DIR/certificate.o" \
    "$BUILD_DIR/certs_manager.o" \
    "$BUILD_DIR/csr.o" \
    "$BUILD_DIR/watch.o" \
    -o "$OUT/cert_manager_fuzzer" \
    -lssl -lcrypto $LIB_FUZZING_ENGINE

# Target 3: csr_and_ca_fuzzer (generateCSRHelper + CSR + bmc-vmi-ca + CLI).
$CXX "${COMPILE_FLAGS[@]}" \
    "$SRC/csr_and_ca_fuzzer.cpp" \
    "$BUILD_DIR/x509_utils.o" \
    "$BUILD_DIR/certificate.o" \
    "$BUILD_DIR/certs_manager.o" \
    "$BUILD_DIR/csr.o" \
    "$BUILD_DIR/watch.o" \
    "$BUILD_DIR/argument.o" \
    "$BUILD_DIR/ca_cert_entry.o" \
    "$BUILD_DIR/ca_certs_manager.o" \
    -o "$OUT/csr_and_ca_fuzzer" \
    -lssl -lcrypto $LIB_FUZZING_ENGINE

for target in parse_cert_fuzzer cert_manager_fuzzer csr_and_ca_fuzzer; do
    cp "$SRC/certs.dict" "$OUT/${target}.dict"
done

# Generate rich seed corpora for all targets (including existing $SRC/corpus/*).
python3 "$SRC/generate_seeds.py" "$OUT" "$SRC/corpus"
