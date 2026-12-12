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

# Apply fuzz patch (adds fuzz_engine option to meson.options)
git apply --ignore-space-change --ignore-whitespace $SRC/fuzz-patch.diff

# Upstream uses std::from_chars in include/ipmid/utils.hpp without including
# <charconv>. This compiles under libstdc++ (transitive include) but fails
# under libc++ (used for fuzzing) with "no member named 'from_chars'".
# Inject the missing include. (Upstream bug — should add #include <charconv>.)
if ! grep -q '#include <charconv>' include/ipmid/utils.hpp; then
    sed -i '/#include <chrono>/i #include <charconv>' include/ipmid/utils.hpp
fi

# Disable transport/serialbridge build (needs systemd pkg-config we don't have)
sed -i "s|subdir('transport/serialbridge')|# subdir('transport/serialbridge')|" meson.build

# Copy fuzzer source files and logging stub into the test directory
cp $SRC/fuzz_*.cpp $SRC/lg2_stub.cpp test/

if [ "${SANITIZER:-}" = "address" ]; then
    FUZZ_IPMID_ASAN_ARGS="'-DBOOST_USE_ASAN', '-DBOOST_USE_UCONTEXT',"
else
    FUZZ_IPMID_ASAN_ARGS=""
fi

# Append fuzz target definitions to test/meson.build
cat >> test/meson.build << MESON_EOF

# Header-only versions of deps for fuzz targets.
# Using partial_dependency() strips link libraries so we do NOT link against
# phosphor-dbus-interfaces (whose static constructors crash at startup with
# std::bad_array_new_length due to static-init-order fiasco under libc++).
# lg2_stub.cpp provides a no-op lg2::details::do_log() to satisfy the linker.
phosphor_logging_headers = phosphor_logging_dep.partial_dependency(
    compile_args: true, includes: true, sources: true)
phosphor_dbus_interfaces_headers = phosphor_dbus_interfaces_dep.partial_dependency(
    compile_args: true, includes: true, sources: true)

# Fuzz targets
executable(
    'fuzz_payload_unpack',
    ['fuzz_payload_unpack.cpp', 'lg2_stub.cpp'],
    include_directories: root_inc,
    implicit_include_directories: false,
    dependencies: [
        boost,
        crypto,
        phosphor_logging_headers,
        sdbusplus_dep,
        libsystemd_dep,
    ],
    link_args: get_option('fuzz_engine').split() + ['-Wl,-rpath,\$ORIGIN/lib'],
    install: true,
)

executable(
    'fuzz_fru_area',
    ['fuzz_fru_area.cpp', '../ipmi_fru_info_area.cpp', 'lg2_stub.cpp'],
    include_directories: root_inc,
    implicit_include_directories: false,
    dependencies: [phosphor_logging_headers, sdbusplus_dep],
    link_args: get_option('fuzz_engine').split() + ['-Wl,-rpath,\$ORIGIN/lib'],
    install: true,
)

# Compile sensorutils.cpp directly (instead of using sensorutils_dep which
# transitively links phosphor-dbus-interfaces via phosphor_logging_dep).
executable(
    'fuzz_sensor_utils',
    ['fuzz_sensor_utils.cpp', '../dbus-sdr/sensorutils.cpp', 'lg2_stub.cpp'],
    include_directories: root_inc,
    implicit_include_directories: false,
    dependencies: [phosphor_logging_headers, sdbusplus_dep],
    link_args: get_option('fuzz_engine').split() + ['-Wl,-rpath,\$ORIGIN/lib'],
    install: true,
)

executable(
    'fuzz_ipmid',
    [
        'fuzz_ipmid.cpp',
        'lg2_stub.cpp',
        '../app/channel.cpp',
        '../app/watchdog.cpp',
        '../app/watchdog_service.cpp',
        '../apphandler.cpp',
        '../chassishandler.cpp',
        '../dcmihandler.cpp',
        '../globalhandler.cpp',
        '../groupext.cpp',
        '../host-cmd-manager.cpp',
        '../ipmi_fru_info_area.cpp',
        '../ipmisensor.cpp',
        '../libipmid/entity_map_json.cpp',
        '../libipmid/sdbus-asio.cpp',
        '../libipmid/signals.cpp',
        '../libipmid/systemintf-sdbus.cpp',
        '../libipmid/utils.cpp',
        '../oem/arm/apphandler.cpp',
        '../oem/nvidia/biosconfigcommands.cpp',
        '../oem/nvidia/bootstrap-credentials-oem-cmds.cpp',
        '../oem/nvidia/sbmr-oem.cpp',
        '../read_fru_data.cpp',
        '../redfishhostinterface.cpp',
        '../sbmrhandler.cpp',
        '../selutility.cpp',
        '../sensordatahandler.cpp',
        '../sensorhandler.cpp',
        '../settings.cpp',
        '../storageaddsel.cpp',
        '../storagehandler.cpp',
        '../sys_info_param.cpp',
        '../transporthandler.cpp',
        '../user_channel/channel_layer.cpp',
        '../user_channel/channel_mgmt.cpp',
        '../user_channel/channelcommands.cpp',
        '../user_channel/cipher_mgmt.cpp',
        '../user_channel/passwd_mgr.cpp',
        '../user_channel/user_layer.cpp',
        '../user_channel/user_mgmt.cpp',
        '../user_channel/usercommands.cpp',
        generated_src,
        conf_h,
    ],
    include_directories: [
        root_inc,
        include_directories('../user_channel', '../oem/nvidia'),
    ],
    implicit_include_directories: false,
    cpp_args: [
        '-DFUZZING',
        '-DARM_SBMR_SUPPORT',
        '-Dconstructor=used',
        ${FUZZ_IPMID_ASAN_ARGS}
    ],
    dependencies: [
        boost,
        crypto,
        libsystemd_dep,
        nlohmann_json_dep,
        pam,
        phosphor_dbus_interfaces_headers,
        phosphor_logging_headers,
        sdbusplus_dep,
        stdplus_dep,
    ],
    link_args: get_option('fuzz_engine').split() + ['-Wl,-rpath,\$ORIGIN/lib'],
    install: true,
)
MESON_EOF

# Remove boost wrap — we use system boost (libboost-all-dev), not the cmake subproject.
# meson subprojects download fails on boost.wrap since it has no meson.build.
rm -f subprojects/boost.wrap
rm -rf subprojects/boost-*

# Download meson subprojects (sdbusplus, phosphor-logging, etc.)
meson subprojects download

# stdplus is not in the wrap files but is a required dependency.
# Clone it and create a proper wrap file so meson can resolve it for all subprojects.
git clone --depth 1 https://github.com/openbmc/stdplus subprojects/stdplus
cat > subprojects/stdplus.wrap << 'WRAPEOF'
[wrap-git]
url = https://github.com/openbmc/stdplus.git
revision = HEAD

[provide]
stdplus = stdplus_dep
WRAPEOF

# Remove system gtest/gmock to force using the subproject (built with libc++)
apt-get remove -y libgtest-dev libgmock-dev googletest google-mock || true
rm -rf /usr/src/googletest /usr/src/gtest /usr/src/gmock

# Clone googletest as a subproject (remove any partial download from stdplus first)
rm -rf subprojects/googletest
git clone https://github.com/google/googletest.git --branch v1.15.2 subprojects/googletest

# Force googletest to build statically
find subprojects/googletest -name CMakeLists.txt -exec sed -i '1i set(BUILD_SHARED_LIBS OFF CACHE BOOL "Force static" FORCE)' {} +

# Configure meson
rm -rf build
meson setup build \
    -Dtests=enabled \
    -Dsoftoff=disabled \
    -Dipmi-whitelist=disabled \
    -Dlibuserlayer=enabled \
    -Ddefault_library=static \
    -Db_lto=false \
    -Dfuzz_engine="$LIB_FUZZING_ENGINE" \
    -Dcpp_args="-stdlib=libc++ -Wno-error $CXXFLAGS" \
    -Dc_args="$CFLAGS" \
    -Dcpp_link_args="${LDFLAGS:-$CXXFLAGS}"

# ============================================================
# libc++ compatibility patches for subproject headers
# ============================================================

# stdplus patches (same fixes as bios-bmc-smm-error-logger)
if [ -f subprojects/stdplus/include/stdplus/function_view.hpp ]; then
    sed -i '1i#include <cstddef>\n#include <concepts>\n#include <type_traits>\n#include <memory>' \
        subprojects/stdplus/include/stdplus/function_view.hpp
fi
if [ -f subprojects/stdplus/include/stdplus/debug/lifetime.hpp ]; then
    sed -i '1i#include <cstddef>' \
        subprojects/stdplus/include/stdplus/debug/lifetime.hpp
fi
if [ -f subprojects/stdplus/include/stdplus/hash.hpp ]; then
    sed -i '1i#include <functional>' subprojects/stdplus/include/stdplus/hash.hpp
    sed -i '/^namespace std$/,/}/ { /template <class Key>/d; /struct hash;/d; }' \
        subprojects/stdplus/include/stdplus/hash.hpp
fi
if [ -f subprojects/stdplus/include/stdplus/net/addr/ip.hpp ]; then
    sed -i '1i#include <format>' subprojects/stdplus/include/stdplus/net/addr/ip.hpp
    sed -i '/template <typename T, typename CharT>/d' subprojects/stdplus/include/stdplus/net/addr/ip.hpp
    sed -i '/struct formatter;/d' subprojects/stdplus/include/stdplus/net/addr/ip.hpp
fi
if [ -f subprojects/stdplus/include/stdplus/net/addr/subnet.hpp ]; then
    sed -i '1i#include <format>' subprojects/stdplus/include/stdplus/net/addr/subnet.hpp
    sed -i '/template <typename T, typename CharT>/d' subprojects/stdplus/include/stdplus/net/addr/subnet.hpp
    sed -i '/struct formatter;/d' subprojects/stdplus/include/stdplus/net/addr/subnet.hpp
fi
if [ -f subprojects/stdplus/include/stdplus/str/cat.hpp ]; then
    sed -i '1i#include <algorithm>' subprojects/stdplus/include/stdplus/str/cat.hpp
fi
if [ -f subprojects/stdplus/include/stdplus/net/addr/ether.hpp ]; then
    sed -i '1i#include <format>' subprojects/stdplus/include/stdplus/net/addr/ether.hpp
    sed -i '/template <typename T, typename CharT>/d' subprojects/stdplus/include/stdplus/net/addr/ether.hpp
    sed -i '/struct formatter;/d' subprojects/stdplus/include/stdplus/net/addr/ether.hpp
fi
if [ -f subprojects/stdplus/include/stdplus/numeric/endian.hpp ]; then
    sed -i '1i#include <format>' subprojects/stdplus/include/stdplus/numeric/endian.hpp
    sed -i '/template <typename T, typename CharT>/d' subprojects/stdplus/include/stdplus/numeric/endian.hpp
    sed -i '/struct formatter;/d' subprojects/stdplus/include/stdplus/numeric/endian.hpp
fi

# sdbusplus patch: std::move_only_function not available in older libc++
if [ -f subprojects/sdbusplus/include/sdbusplus/asio/connection.hpp ]; then
    sed -i 's/std::move_only_function/std::function/g' \
        subprojects/sdbusplus/include/sdbusplus/asio/connection.hpp
fi

# sdbusplus patch: close() needs unistd.h with some libc++ versions
if [ -f subprojects/sdbusplus/include/sdbusplus/event.hpp ]; then
    grep -q '#include <unistd.h>' subprojects/sdbusplus/include/sdbusplus/event.hpp || \
        sed -i '1i#include <unistd.h>' subprojects/sdbusplus/include/sdbusplus/event.hpp
fi

# stdexec patch: std::launder needs <new> with libc++
if [ -d subprojects/stdexec ]; then
    find subprojects/stdexec -name '__utility.hpp' -exec \
        sed -i '1i#include <new>' {} +
fi

# boost container_hash: std::unary_function removed in C++17 with libc++
find /usr/include/boost -name hash.hpp -path '*/container_hash/*' -exec \
    sed -i 's/struct hash_base : std::unary_function<T, std::size_t>/struct hash_base/' {} + 2>/dev/null || true

# Build fuzz targets
ninja -C build -v -j$(nproc) \
    test/fuzz_payload_unpack \
    test/fuzz_fru_area \
    test/fuzz_sensor_utils \
    test/fuzz_ipmid

# Copy fuzzers and runtime shared library dependencies to $OUT
cp build/test/fuzz_payload_unpack $OUT/
cp build/test/fuzz_fru_area $OUT/
cp build/test/fuzz_sensor_utils $OUT/
cp build/test/fuzz_ipmid $OUT/

mkdir -p $OUT/lib
for fuzzer in $OUT/fuzz_payload_unpack $OUT/fuzz_fru_area $OUT/fuzz_sensor_utils $OUT/fuzz_ipmid; do
    ldd "$fuzzer" | awk '/=> \// { print $3 }' | while read -r lib; do
        case "$(basename "$lib")" in
            libc.so.*|libm.so.*|libdl.so.*|libpthread.so.*|librt.so.*|libresolv.so.*|ld-linux*)
                ;;
            *)
                [ -e "$OUT/lib/$(basename "$lib")" ] || cp -L "$lib" "$OUT/lib/" || true
                ;;
        esac
    done
done

# Generate structured seed corpus for fuzz_ipmid covering standard, group, and
# OEM IPMI handlers (24-byte Context header + request payload).
python3 - << 'PYEOF'
import hashlib
import os
import struct
import zipfile

def make_input(netfn, cmd, payload=b"", seq=0, lun=0, channel=1, user_id=1,
               session_id=0, rq_sa=0x20, host_idx=0):
    hdr = struct.pack("<BBBBiiIii", seq, netfn, lun, cmd, channel, user_id,
                      session_id, rq_sa, host_idx)
    return hdr + payload

seeds = [
    # Chassis (NetFn 0x00)
    make_input(0x00, 0x00),
    make_input(0x00, 0x01),
    make_input(0x00, 0x02, b"\x00"),
    make_input(0x00, 0x04, b"\x01\x01"),
    make_input(0x00, 0x05, b"\x00\x01\x02\x03\x04\x05"),
    make_input(0x00, 0x06, b"\x01"),
    make_input(0x00, 0x08, b"\x05\x80\x00\x00\x00\x00"),
    make_input(0x00, 0x09, b"\x05\x00\x00"),
    make_input(0x00, 0x0f),
    # Sensor/Event (NetFn 0x04)
    make_input(0x04, 0x02, b"\x00\x01\x02\x03\x04\x05\x06\x07"),
    make_input(0x04, 0x20, b"\x00"),
    make_input(0x04, 0x21, b"\x00\x00\x00\x00\xff\xff"),
    make_input(0x04, 0x26, b"\x60\x1b\x01\x02\x03\x04\x05\x06"),
    make_input(0x04, 0x27, b"\x60"),
    make_input(0x04, 0x29, b"\x60"),
    make_input(0x04, 0x2d, b"\x60"),
    make_input(0x04, 0x2f, b"\x60"),
    make_input(0x04, 0x30, b"\x60\x01\x00\x00\x00\x00\x00\x00\x00\x00"),
    # App / Channel / User / Watchdog (NetFn 0x06)
    make_input(0x06, 0x01),
    make_input(0x06, 0x02),
    make_input(0x06, 0x04),
    make_input(0x06, 0x06, b"\x01"),
    make_input(0x06, 0x07),
    make_input(0x06, 0x08),
    make_input(0x06, 0x22),
    make_input(0x06, 0x24, b"\x01\x00\x00\x00\x10\x00"),
    make_input(0x06, 0x25),
    make_input(0x06, 0x2e, b"\x0f"),
    make_input(0x06, 0x31),
    make_input(0x06, 0x37),
    make_input(0x06, 0x38, b"\x81\x04"),
    make_input(0x06, 0x40, b"\x01\x42\x04"),
    make_input(0x06, 0x41, b"\x01\x80"),
    make_input(0x06, 0x42, b"\x01"),
    make_input(0x06, 0x43, b"\x01\x01\x14\x00"),
    make_input(0x06, 0x44, b"\x01\x01"),
    make_input(0x06, 0x45, b"\x01root\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
    make_input(0x06, 0x46, b"\x01"),
    make_input(0x06, 0x47, b"\x01\x02" + b"0penBmc1\x00\x00\x00\x00\x00\x00\x00\x00"),
    make_input(0x06, 0x4c, b"\x01\x01\x02\x00\x00\x00"),
    make_input(0x06, 0x4d, b"\x01\x01"),
    make_input(0x06, 0x54, b"\x01\x00\x80"),
    make_input(0x06, 0x57, b"\x00"),
    make_input(0x06, 0x58, b"\x01\x00\x00test-host\x00\x00\x00\x00\x00"),
    make_input(0x06, 0x59, b"\x00\x01\x00\x00"),
    # Storage: FRU / SDR / SEL (NetFn 0x0A)
    make_input(0x0a, 0x10, b"\x00"),
    make_input(0x0a, 0x11, b"\x00\x00\x00\x10"),
    make_input(0x0a, 0x20),
    make_input(0x0a, 0x22),
    make_input(0x0a, 0x23, b"\x00\x00\x00\x00\x00\xff"),
    make_input(0x0a, 0x40),
    make_input(0x0a, 0x42),
    make_input(0x0a, 0x43, b"\x00\x00\x00\x00\x00\xff"),
    make_input(0x0a, 0x44, bytes(range(16))),
    make_input(0x0a, 0x46, b"\x00\x00"),
    make_input(0x0a, 0x47, b"\x00\x00CLR\xaa"),
    make_input(0x0a, 0x48),
    make_input(0x0a, 0x49, b"\x01\x02\x03\x04"),
    make_input(0x0a, 0x5c),
    # Transport: LAN / SOL (NetFn 0x0C)
    make_input(0x0c, 0x01, b"\x01\x03\xc0\xa8\x01\x0a"),
    make_input(0x0c, 0x01, b"\x01\x04\x01"),
    make_input(0x0c, 0x01, b"\x01\x06\xff\xff\xff\x00"),
    make_input(0x0c, 0x02, b"\x01\x03\x00\x00"),
    make_input(0x0c, 0x21, b"\x01\x01\x01"),
    make_input(0x0c, 0x22, b"\x01\x01\x00\x00"),
    # Group Extension (NetFn 0x2C): DCMI (0xDC), Redfish (0x52), SBMR (0xAE)
    make_input(0x2c, 0x00, b"\xdc"),
    make_input(0x2c, 0x01, b"\xdc\x01"),
    make_input(0x2c, 0x02, b"\xdc\x01\x00\x00\x00"),
    make_input(0x2c, 0x03, b"\xdc\x00\x00"),
    make_input(0x2c, 0x04, b"\xdc\x00\x00\x64\x00\x01\xe8\x03\x00\x00\x10\x27\x00\x00\x00"),
    make_input(0x2c, 0x05, b"\xdc\x01"),
    make_input(0x2c, 0x06, b"\xdc\x00\x10"),
    make_input(0x2c, 0x07, b"\xdc\x00\x08bmc-test"),
    make_input(0x2c, 0x09, b"\xdc\x00\x10"),
    make_input(0x2c, 0x0a, b"\xdc\x00\x08host-mc\x00"),
    make_input(0x2c, 0x12, b"\xdc\x01\x01"),
    make_input(0x2c, 0x13, b"\xdc\x01\x00"),
    make_input(0x2c, 0x01, b"\x52\x01"),
    make_input(0x2c, 0x01, b"\xae" + bytes(9)),
    make_input(0x2c, 0x02, b"\xae"),
    # Nvidia Group / OEM commands (Group 0x3C / NetFn 0x3C)
    make_input(0x3c, 0x31, b"\x01"),
    make_input(0x3c, 0x32, b"\x00" + bytes(65)),
    make_input(0x3c, 0x02, b"\x01"),
    make_input(0x3c, 0x82, bytes(12) + b"boot-ok"),
]

out_zip = os.path.join(os.environ["OUT"], "fuzz_ipmid_seed_corpus.zip")
with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
    for seed in seeds:
        zf.writestr(hashlib.sha256(seed).hexdigest(), seed)
PYEOF
