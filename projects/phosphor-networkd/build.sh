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

SRC_DIR=$SRC/phosphor-networkd
STDPLUS_DIR=$SRC/stdplus
BUILD_DIR=$WORK/build
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

# Patch stdplus for libc++ compatibility (idempotent across rebuilds).
git -C "$STDPLUS_DIR" checkout -- . || true
git -C "$STDPLUS_DIR" apply "$SRC/stdplus.patch"

# Reset upstream source tree for clean local rebuilds.
git -C "$SRC_DIR" checkout -- . || true

# libc++ does not yet implement C++23 std::move_only_function; all callers in
# phosphor-networkd pass copyable lambdas, so std::function is an ODR-safe drop-in.
sed -i 's/std::move_only_function/std::function/g' \
    "$SRC_DIR/src/types.hpp" \
    "$SRC_DIR/src/network_manager.hpp"

# Expose internal helpers cleanly for in-process fuzzing (ODR-safe).
if ! grep -q 'fuzzHandleNetlinkMsg' "$SRC_DIR/src/rtnetlink_server.cpp"; then
    cat << 'EOF' >> "$SRC_DIR/src/rtnetlink_server.cpp"

namespace phosphor::network::netlink
{
void fuzzHandleNetlinkMsg(Manager& m, const nlmsghdr& hdr,
                          std::string_view data)
{
    handler(m, hdr, data);
}
} // namespace phosphor::network::netlink
EOF
fi

if ! grep -q 'fuzzNcsiSendCallback' "$SRC_DIR/src/ncsi_util.cpp"; then
    cat << 'EOF' >> "$SRC_DIR/src/ncsi_util.cpp"

namespace phosphor::network::ncsi
{
int fuzzNcsiSendCallback(struct nl_msg* msg, NCSIResponse& outResp)
{
    internal::sendCallBackContext ctx{};
    int rc = internal::sendCallBack(msg, &ctx);
    outResp = std::move(ctx.resp);
    return rc;
}

int fuzzNcsiInfoCallback(struct nl_msg* msg, InterfaceInfo& outInfo)
{
    internal::infoCallBackContext ctx{.info = &outInfo};
    return internal::infoCallBack(msg, &ctx);
}
} // namespace phosphor::network::ncsi
EOF
fi

if ! grep -q 'fuzzNcsiCmdHelpers' "$SRC_DIR/src/ncsi_cmd.cpp"; then
    cat << 'EOF' >> "$SRC_DIR/src/ncsi_cmd.cpp"

namespace phosphor::network::ncsi
{
void fuzzNcsiCmdHelpers(std::unique_ptr<Interface> iface,
                        std::optional<uint8_t> pkg,
                        std::optional<uint8_t> chan,
                        bool verbose,
                        uint8_t subMode,
                        uint32_t dumpHandle,
                        const std::string& dumpFile,
                        const std::string& mctpStr,
                        const std::vector<std::string>& args)
{
    (void)parseMCTPAddress(mctpStr);
    (void)getDescForResponse(static_cast<uint16_t>(dumpHandle & 0xFFFF));
    (void)getDescForReason(static_cast<uint16_t>((dumpHandle >> 16) & 0xFFFF));

    GlobalOptions opts{};
    opts.interface = std::move(iface);
    opts.package = pkg;
    opts.channel = chan;
    opts.verbose = verbose;

    std::vector<const char*> argv;
    argv.reserve(args.size() + 1);
    argv.push_back("ncsi-cmd");
    for (const auto& a : args)
    {
        argv.push_back(a.c_str());
    }

    switch (subMode % 4)
    {
        case 0:
            (void)ncsiCommandRaw(opts, static_cast<int>(argv.size()),
                                 argv.data());
            break;
        case 1:
            (void)ncsiCommandOEM(opts, static_cast<int>(argv.size()),
                                 argv.data());
            break;
        case 2:
            (void)ncsiDump(opts, dumpHandle, dumpFile);
            break;
        case 3:
            (void)ncsiDiscover(opts);
            break;
    }
}
} // namespace phosphor::network::ncsi
EOF
fi

# Generate config.h matching upstream meson.build.
cat << 'EOF' > "$BUILD_DIR/config.h"
#pragma once
#define DEFAULT_BUSNAME "xyz.openbmc_project.Network"
#define LINK_LOCAL_AUTOCONFIGURATION 1
#define ENABLE_IPV6_ACCEPT_RA 1
#define SYNC_MAC_FROM_INVENTORY 0
#define PERSIST_MAC 1
#define FORCE_SYNC_MAC_FROM_INVENTORY 0
EOF

NL_CFLAGS=$(pkg-config --cflags libnl-3.0 libnl-genl-3.0)
NL_STATIC_LIBS="/usr/lib/x86_64-linux-gnu/libnl-genl-3.a /usr/lib/x86_64-linux-gnu/libnl-3.a"

COMMON_INCLUDES=(
    -I"$BUILD_DIR"
    -I"$SRC/pnd_shims"
    -I"$SRC_DIR/src"
    -I"$STDPLUS_DIR/include"
    -I"$STDPLUS_DIR/include-fd"
    $NL_CFLAGS
)

COMPILE_FLAGS=(
    $CXXFLAGS
    -std=c++23
    -DFMT_HEADER_ONLY=1
    "${COMMON_INCLUDES[@]}"
)

compile_obj() {
    local src="$1"
    local name="$2"
    shift 2
    $CXX "${COMPILE_FLAGS[@]}" "$@" -c "$src" -o "$BUILD_DIR/${name}.o"
}

MAX_JOBS=$(nproc)
PIDS=()
run_bg() {
    "$@" &
    PIDS+=($!)
    if [ "${#PIDS[@]}" -ge "$MAX_JOBS" ]; then
        wait "${PIDS[0]}"
        PIDS=("${PIDS[@]:1}")
    fi
}

wait_all() {
    for pid in "${PIDS[@]}"; do
        wait "$pid"
    done
    PIDS=()
}

# Build stdplus (minimal set of non-empty translation units).
STDPLUS_OBJS=()
for rel in \
    debug/lifetime \
    exception \
    fd/atomic \
    fd/create \
    fd/dupable \
    fd/fmt \
    fd/impl \
    fd/line \
    fd/managed \
    fd/mmap \
    fd/ops \
    net/addr/ether \
    net/addr/hostname \
    net/addr/ip \
    net/addr/subnet \
    numeric/str \
    print \
    str/buf \
    zstring \
    zstring_view
do
    name="stdplus_${rel//\//_}"
    run_bg compile_obj "$STDPLUS_DIR/src/${rel}.cpp" "$name"
    STDPLUS_OBJS+=("$BUILD_DIR/${name}.o")
done

# Build phosphor-networkd first-party sources.
for mod in \
    config_parser \
    util \
    netlink \
    rtnetlink \
    types \
    dns_updater \
    dhcp_configuration \
    ipaddress \
    neighbor \
    static_gateway \
    system_configuration \
    hostname_manager \
    ethernet_interface \
    network_manager \
    rtnetlink_server \
    ncsi_util
do
    run_bg compile_obj "$SRC_DIR/src/${mod}.cpp" "$mod"
done

run_bg compile_obj "$SRC_DIR/src/ncsi_cmd.cpp" "ncsi_cmd" -Dmain=ncsi_cmd_main -include charconv
run_bg compile_obj "$SRC/system_queries_stubs.cpp" "system_queries_stubs"
wait_all

# Target 1: config_parser_fuzzer (preserved name).
$CXX "${COMPILE_FLAGS[@]}" \
    "$SRC/config_parser_fuzzer.cpp" \
    "$BUILD_DIR/config_parser.o" \
    "$BUILD_DIR/util.o" \
    "$BUILD_DIR/dns_updater.o" \
    "${STDPLUS_OBJS[@]}" \
    -o "$OUT/config_parser_fuzzer" \
    $LIB_FUZZING_ENGINE

# Target 2: rtnetlink_fuzzer (preserved name).
$CXX "${COMPILE_FLAGS[@]}" \
    "$SRC/rtnetlink_fuzzer.cpp" \
    "$BUILD_DIR/netlink.o" \
    "$BUILD_DIR/rtnetlink.o" \
    "$BUILD_DIR/types.o" \
    "$BUILD_DIR/util.o" \
    "$BUILD_DIR/config_parser.o" \
    "${STDPLUS_OBJS[@]}" \
    -o "$OUT/rtnetlink_fuzzer" \
    $LIB_FUZZING_ENGINE

# Target 3: util_fuzzer (preserved name).
$CXX "${COMPILE_FLAGS[@]}" \
    "$SRC/util_fuzzer.cpp" \
    "$BUILD_DIR/util.o" \
    "$BUILD_DIR/config_parser.o" \
    "$BUILD_DIR/types.o" \
    "${STDPLUS_OBJS[@]}" \
    -o "$OUT/util_fuzzer" \
    $LIB_FUZZING_ENGINE

# Target 4: network_manager_fuzzer (Manager/EthernetInterface/DHCP/IP/Neighbor/Gateway/VLAN).
$CXX "${COMPILE_FLAGS[@]}" \
    "$SRC/network_manager_fuzzer.cpp" \
    "$BUILD_DIR/config_parser.o" \
    "$BUILD_DIR/util.o" \
    "$BUILD_DIR/netlink.o" \
    "$BUILD_DIR/rtnetlink.o" \
    "$BUILD_DIR/types.o" \
    "$BUILD_DIR/dhcp_configuration.o" \
    "$BUILD_DIR/ipaddress.o" \
    "$BUILD_DIR/neighbor.o" \
    "$BUILD_DIR/static_gateway.o" \
    "$BUILD_DIR/system_configuration.o" \
    "$BUILD_DIR/hostname_manager.o" \
    "$BUILD_DIR/ethernet_interface.o" \
    "$BUILD_DIR/network_manager.o" \
    "$BUILD_DIR/rtnetlink_server.o" \
    "$BUILD_DIR/system_queries_stubs.o" \
    "${STDPLUS_OBJS[@]}" \
    -o "$OUT/network_manager_fuzzer" \
    $LIB_FUZZING_ENGINE

# Target 5: ncsi_fuzzer (NCSI response parsing, generic netlink callbacks, ncsi-cmd).
$CXX "${COMPILE_FLAGS[@]}" \
    "$SRC/ncsi_fuzzer.cpp" \
    "$BUILD_DIR/ncsi_util.o" \
    "$BUILD_DIR/ncsi_cmd.o" \
    "${STDPLUS_OBJS[@]}" \
    -o "$OUT/ncsi_fuzzer" \
    $NL_STATIC_LIBS $LIB_FUZZING_ENGINE

cp "$SRC/config_parser_fuzzer.dict" "$OUT/config_parser_fuzzer.dict"
cp "$SRC/config_parser_fuzzer.dict" "$OUT/network_manager_fuzzer.dict"

python3 "$SRC/generate_seeds.py" "$OUT" "$SRC/corpus"
