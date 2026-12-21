#!/usr/bin/env python3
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
"""Package existing and generated structured seed corpora for phosphor-networkd."""

import os
import socket
import struct
import sys
import zipfile


def nl_align(n):
    return (n + 3) & ~3


def rta(attr_type, payload):
    length = 4 + len(payload)
    padded = payload + b"\x00" * (nl_align(length) - length)
    return struct.pack("<HH", length, attr_type) + padded


def nlmsg(msg_type, flags, payload):
    length = 16 + len(payload)
    padded = payload + b"\x00" * (nl_align(length) - length)
    return struct.pack("<IHHII", length, msg_type, flags, 1, 1) + padded


def write_zip(zip_path, entries):
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)


def load_existing(corpus_dir):
    entries = {}
    if os.path.isdir(corpus_dir):
        for fname in sorted(os.listdir(corpus_dir)):
            fpath = os.path.join(corpus_dir, fname)
            if os.path.isfile(fpath):
                with open(fpath, "rb") as f:
                    entries[fname] = f.read()
    return entries


def make_ncsi_resp(opcode, resp_code, reason_code, extra_payload):
    # NCSIPacketHeader (16 bytes) + NCSIResponsePayload (4 bytes) + extra
    body = struct.pack(">HH", resp_code, reason_code) + extra_payload
    hdr = struct.pack(
        ">BBBBBBHII",
        0,                  # MCID
        1,                  # revision
        0,                  # reserved
        1,                  # id
        opcode | 0x80,      # type
        0,                  # channel
        len(body),          # length (12-bit)
        0,
        0,
    )
    return hdr + body


def main():
    out_dir = sys.argv[1]
    corpus_root = sys.argv[2]

    # --- 1. config_parser_fuzzer ---
    cfg_seeds = load_existing(os.path.join(corpus_root, "config_parser"))
    cfg_seeds["full_bmc.network"] = (
        b"[Match]\nName=eth0\n"
        b"[Link]\nMACAddress=02:11:22:33:44:55\nActivationPolicy=up\n"
        b"[Network]\nDHCP=ipv4\nIPv6AcceptRA=true\n"
        b"DNS=8.8.8.8\nDNS=2001:4860:4860::8888\n"
        b"NTP=pool.ntp.org\nDomains=example.com\n"
        b"Address=192.168.1.10/24\n"
        b"[DHCPv4]\nUseDNS=true\nUseNTP=false\nUseHostname=yes\n"
        b"SendHostname=no\nUseDomains=1\nClientIdentifier=mac\n"
        b"[DHCPv6]\nUseDNS=0\nUseNTP=on\nUseDomains=off\n"
        b"[Route]\nGateway=192.168.1.1\nGatewayOnLink=true\n"
    )
    cfg_seeds["dhcp_v6_fallback.network"] = (
        b"[Network]\nDHCP=ipv6\nIPv6AcceptRA=false\n"
        b"[DHCP]\nUseDNS=false\nUseNTP=true\nUseDomains=no\n"
        b"UseHostname=0\nSendHostname=1\n"
    )
    cfg_seeds["dhcp_bool_and_invalid.network"] = (
        b"[Network]\nDHCP=true\nIPv6AcceptRA=bogus\n"
        b"[DHCPv4]\nUseDNS=bogus\n"
    )
    cfg_seeds["dhcp_invalid.network"] = b"[Network]\nDHCP=bogus\n"
    cfg_seeds["warnings.network"] = (
        b"# comment\n; semicolon\norphan=val\n[Broken\n[Sec] extra\nmissing_eq\n"
    )
    cfg_seeds["short.network"] = b"yes"
    write_zip(os.path.join(out_dir, "config_parser_fuzzer_seed_corpus.zip"), cfg_seeds)

    # --- 2. rtnetlink_fuzzer ---
    rt_seeds = load_existing(os.path.join(corpus_root, "rtnetlink"))
    # Valid ifinfomsg with IFNAME, ADDRESS, MTU, LINK, LINKINFO(vlan)
    ifinfo = struct.pack("<BBHiII", 0, 0, 1, 2, 0x10043, 0)
    vlan_data = rta(1, struct.pack("<H", 100))  # IFLA_VLAN_ID = 1
    linkinfo = rta(1, b"vlan\x00") + rta(2, vlan_data)  # IFLA_INFO_KIND=1, DATA=2
    rt_seeds["valid_vlan_ifinfo.bin"] = (
        ifinfo
        + rta(3, b"eth0.100\x00")                       # IFLA_IFNAME
        + rta(1, bytes([2, 0x11, 0x22, 0x33, 0x44, 5])) # IFLA_ADDRESS
        + rta(4, struct.pack("<I", 1500))               # IFLA_MTU
        + rta(5, struct.pack("<I", 1))                  # IFLA_LINK
        + rta(18, linkinfo)                             # IFLA_LINKINFO
    )
    # Valid ifaddrmsg (IPv4 + IPv6)
    ifaddr4 = struct.pack("<BBBBI", socket.AF_INET, 24, 0, 0, 2)
    rt_seeds["valid_addr4.bin"] = (
        ifaddr4
        + rta(1, socket.inet_pton(socket.AF_INET, "192.168.1.10"))  # IFA_ADDRESS
        + rta(8, struct.pack("<I", 0x80))                           # IFA_FLAGS
    )
    ifaddr6 = struct.pack("<BBBBI", socket.AF_INET6, 64, 0, 0, 2)
    rt_seeds["valid_addr6.bin"] = (
        ifaddr6
        + rta(1, socket.inet_pton(socket.AF_INET6, "2001:db8::1"))
    )
    # Valid ndmsg (neighbor)
    ndm = struct.pack("<BBHiHBB", socket.AF_INET, 0, 0, 2, 0x80, 0, 0)
    rt_seeds["valid_neigh.bin"] = (
        ndm
        + rta(1, socket.inet_pton(socket.AF_INET, "192.168.1.1"))   # NDA_DST
        + rta(2, bytes([2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]))          # NDA_LLADDR
    )
    # Valid rtmsg (default IPv4 & IPv6 gateway)
    rtm4 = struct.pack("<BBBBBBBBI", socket.AF_INET, 0, 0, 0, 254, 0, 0, 1, 0)
    rt_seeds["valid_gw4.bin"] = (
        rtm4
        + rta(4, struct.pack("<i", 2))                              # RTA_OIF
        + rta(5, socket.inet_pton(socket.AF_INET, "192.168.1.1"))   # RTA_GATEWAY
    )
    # Multi-part netlink message: RTM_NEWLINK + NLMSG_NOOP + NLMSG_DONE
    rt_seeds["nlmsg_multi.bin"] = (
        nlmsg(16, 2, rt_seeds["valid_vlan_ifinfo.bin"])  # RTM_NEWLINK, NLM_F_MULTI
        + nlmsg(1, 2, b"")                               # NLMSG_NOOP
        + nlmsg(3, 2, struct.pack("<i", 0))              # NLMSG_DONE
    )
    # NLMSG_ERROR ACK
    rt_seeds["nlmsg_err.bin"] = nlmsg(2, 0, struct.pack("<i", 0) + b"\x00" * 16)
    write_zip(os.path.join(out_dir, "rtnetlink_fuzzer_seed_corpus.zip"), rt_seeds)

    # --- 3. util_fuzzer ---
    util_seeds = load_existing(os.path.join(corpus_root, "util"))
    util_seeds["m0_ipv4.bin"] = bytes([0]) + b"\x0a\x00\x00\x01" + bytes([0])
    util_seeds["m0_ipv6_ll.bin"] = (
        bytes([0]) + bytes([0xfe, 0x80] + [0] * 13 + [1]) + bytes([1])
    )
    util_seeds["m0_ipv6_global.bin"] = (
        bytes([0]) + bytes([0x20, 0x01, 0x0d, 0xb8] + [0] * 11 + [1]) + bytes([1])
    )
    util_seeds["m0_bad_fam.bin"] = bytes([0]) + b"\x01\x02\x03" + bytes([5])
    util_seeds["m1_eth0.txt"] = bytes([1]) + b"eth0"
    util_seeds["m1_eth12.txt"] = bytes([1]) + b"eth12"
    util_seeds["m1_eth_bad.txt"] = bytes([1]) + b"ethabc"
    util_seeds["m1_wlan0.txt"] = bytes([1]) + b"wlan0"
    util_seeds["m2_intf_list.txt"] = bytes([2]) + b"  eth0 , lo ,  usb0 ,  "
    util_seeds["m3_ntp_ip.txt"] = bytes([3]) + b"192.168.1.1"
    util_seeds["m3_ntp_host.txt"] = bytes([3]) + b"pool.ntp.org"
    util_seeds["m3_ntp_bad.txt"] = bytes([3]) + b"-invalid..host-"
    util_seeds["m4_ipv4.txt"] = bytes([4]) + b"192.168.1.10"
    util_seeds["m4_ipv6.txt"] = bytes([4]) + b"2001:db8::1"
    util_seeds["m4_mac.txt"] = bytes([4]) + b"02:11:22:33:44:55"
    util_seeds["m4_subnet4.txt"] = bytes([4]) + b"10.0.0.1/24"
    util_seeds["m4_subnet6.txt"] = bytes([4]) + b"2001:db8::1/64"
    util_seeds["m4_host.txt"] = bytes([4]) + b"bmc-node01.example.com"
    util_seeds["m5_combined.txt"] = bytes([5]) + b"eth1,192.168.0.1"
    util_seeds["m6_fdp.bin"] = (
        bytes([6])
        + b"\x0a\x00\x00\x01\\"
        + bytes([0xfe, 0x80] + [0] * 13 + [1])
        + b"eth2\\eth0, lo\\2001:db8::1"
        + bytes([0])
    )
    write_zip(os.path.join(out_dir, "util_fuzzer_seed_corpus.zip"), util_seeds)

    # --- 4. network_manager_fuzzer ---
    # Helper to encode FuzzedDataProvider inputs: strings from front (separated
    # by '\'), integral/bool consumers from back (in reverse consumption order).
    def make_mgr_seed(front_chunks, back_bytes):
        return b"\\".join(front_chunks) + b"\\" + bytes(reversed(back_bytes))

    mgr_seeds = {}
    # Seed 1: pre-config + create IPv4/IPv6 + delete IP + create/delete Neighbor
    # + create/delete StaticGateway + DHCP4/DHCP6 setters + reload + write
    mgr_seeds["crud_and_dhcp"] = make_mgr_seed(
        [
            (
                b"[Match]\nName=eth0\n[Network]\nDHCP=ipv4\nIPv6AcceptRA=true\n"
                b"DNS=8.8.8.8\nNTP=1.2.3.4\nDomains=bmc.local\n"
                b"[DHCPv4]\nUseDNS=true\nUseNTP=true\nUseHostname=true\n"
                b"SendHostname=true\nUseDomains=true\n"
            ),
            b"192.168.1.10",        # op 2: ip v4
            b"2001:db8::10",        # op 2: ip v6
            b"192.168.1.20",        # op 4: neighbor ip
            b"02:11:22:33:44:55",   # op 4: neighbor mac
            b"192.168.1.1",         # op 6: staticGateway v4
            b"2001:db8::1",         # op 6: staticGateway v6
            b"192.168.1.254",       # op 10: defaultGateway
            b"2001:db8::fe",        # op 10: defaultGateway6
            b"bmc-hostname-01",     # op 18: hostName
        ],
        [
            1,                      # has preConf = true
            14,                     # numOps = 15 (1 + 14)
            2, 0, 1, 24,            # op 2: ip v4 /24
            2, 0, 0, 64,            # op 2: ip v6 /64
            4, 0,                   # op 4: neighbor
            6, 0, 1,                # op 6: staticGateway v4
            6, 0, 0,                # op 6: staticGateway v6
            23, 0, 0, 0x00, 0,      # op 23: dhcp4Conf all false
            23, 0, 1, 0x00, 0,      # op 23: dhcp6Conf all false
            10, 0, 1,               # op 10: defaultGateway
            10, 0, 0,               # op 10: defaultGateway6
            12, 0, 5, 0, 0, 0, 1, 0, 0,  # op 12: DHCP=none, RA/NIC/MTU
            18,                     # op 18: hostName
            3, 0,                   # op 3: delete IP
            5, 0,                   # op 5: delete Neighbor
            7, 0,                   # op 7: delete StaticGateway
            19,                     # op 19: run reload hooks
        ],
    )
    # Seed 2: VLAN create/delete, MAC, DNS/NTP/Domains, Manager add/remove
    # address/neighbor/gateway/interface, deleteAll, reset
    mgr_seeds["vlan_mac_servers_reset"] = make_mgr_seed(
        [
            b"02:aa:bb:cc:dd:ee",   # op 9: macAddress
            b"8.8.8.8", b"2001:4860:4860::8888",  # op 11: staticNameServers
            b"pool.ntp.org", b"1.2.3.4",          # op 11: staticNTPServers
            b"example.com",                        # op 11: domainName
            b"192.168.1.99",                       # op 16: addStaticGateway
        ],
        [
            0,                      # has preConf = false
            15,                     # numOps = 16
            8, 1, 100, 0,           # op 8: vlan("eth0", 100)
            23, 1, 0, 0x1f, 1,      # op 23: delete VLAN
            9, 0,                   # op 9: macAddress
            11, 0, 0, 2,            # op 11: staticNameServers (2)
            11, 0, 1, 2,            # op 11: staticNTPServers (2)
            11, 0, 2, 1,            # op 11: domainName (1)
            11, 0, 3, 0,            # op 11: nameservers()
            13, 0, 1, 10, 23, 1, 0, 0, 0, 0, 1,  # op 13: addAddress v4
            13, 0, 0, 20, 63, 0, 0, 0, 0, 0, 1,  # op 13: addAddress v6
            14, 0, 1, 11, 1, 0x55, 1,            # op 14: addNeighbor
            15, 0, 1, 1, 1,                      # op 15: addDefGw v4
            15, 0, 0, 0, 0, 2, 1,                # op 15: addDefGw v6
            16, 0, 1, 1, 0,                      # op 16: addStaticGateway
            17, 0,                               # op 17: deleteAll + write
            20,                                  # op 20: reset
            21, 0,                               # op 21: removeInterface
        ],
    )
    # Seed 3: rtnetlink_server::handler dispatch (RTM_NEWADDR, RTM_DELADDR,
    # RTM_NEWROUTE, RTM_DELROUTE, RTM_NEWNEIGH, RTM_DELNEIGH)
    ifaddr4_idx1 = (
        struct.pack("<BBBBI", socket.AF_INET, 24, 0, 0, 1)
        + rta(1, socket.inet_pton(socket.AF_INET, "192.168.1.50"))
    )
    rtm4_idx1 = (
        struct.pack("<BBBBBBBBI", socket.AF_INET, 0, 0, 0, 254, 0, 0, 1, 0)
        + rta(4, struct.pack("<i", 1))
        + rta(5, socket.inet_pton(socket.AF_INET, "192.168.1.1"))
    )
    ndm_idx1 = (
        struct.pack("<BBHiHBB", socket.AF_INET, 0, 0, 1, 0x80, 0, 0)
        + rta(1, socket.inet_pton(socket.AF_INET, "192.168.1.2"))
        + rta(2, bytes([2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]))
    )
    mgr_seeds["rtnetlink_dispatch"] = make_mgr_seed(
        [
            ifaddr4_idx1,
            ifaddr4_idx1,
            rtm4_idx1,
            rtm4_idx1,
            ndm_idx1,
            ndm_idx1,
            b"",
        ],
        [
            0,                      # has preConf = false
            6,                      # numOps = 7
            22, 0,                  # RTM_NEWADDR
            22, 1,                  # RTM_DELADDR
            22, 2,                  # RTM_NEWROUTE
            22, 3,                  # RTM_DELROUTE
            22, 4,                  # RTM_NEWNEIGH
            22, 5,                  # RTM_DELNEIGH
            22, 6,                  # unknown nlmsg_type
        ],
    )
    write_zip(
        os.path.join(out_dir, "network_manager_fuzzer_seed_corpus.zip"), mgr_seeds
    )

    # --- 5. ncsi_fuzzer ---
    ncsi_seeds = {}
    valid_resp = make_ncsi_resp(0x50, 0x0000, 0x0000, b"\x01\x02\x03\x04\x05\x06\x07\x08")
    ncsi_seeds["mode0_valid_resp"] = bytes([0]) + valid_resp
    ncsi_seeds["mode0_short"] = bytes([0]) + b"\x00" * 10
    # Mode 1: sendCallBack with NCSI_ATTR_DATA (attr type 5)
    ncsi_seeds["mode1_send_cb"] = bytes([1]) + rta(5, valid_resp)
    # Mode 2: infoCallBack with PACKAGE_LIST (attr 2) -> PKG (attr 1) -> ID (2), FORCED (3), CHANNEL_LIST (4)
    chan_nested = (
        rta(2, struct.pack("<I", 0))         # NCSI_CHANNEL_ATTR_ID
        + rta(3, b"")                        # NCSI_CHANNEL_ATTR_ACTIVE
        + rta(4, b"")                        # NCSI_CHANNEL_ATTR_FORCED
        + rta(5, struct.pack("<I", 1))       # VERSION_MAJOR
        + rta(6, struct.pack("<I", 2))       # VERSION_MINOR
        + rta(7, b"1.2.3\x00")               # VERSION_STR
        + rta(8, struct.pack("<I", 0x1))     # LINK_STATE
        + rta(9, rta(1, struct.pack("<H", 100)))  # VLAN_LIST
    )
    pkg_nested = (
        rta(2, struct.pack("<I", 0))         # NCSI_PKG_ATTR_ID
        + rta(3, b"")                        # NCSI_PKG_ATTR_FORCED
        + rta(4, rta(1, chan_nested))        # NCSI_PKG_ATTR_CHANNEL_LIST
    )
    ncsi_seeds["mode2_info_cb"] = bytes([2]) + rta(2, rta(1, pkg_nested))
    # Mode 3: ncsi-cmd raw / oem / dump / discover
    dump_chunk = make_ncsi_resp(0x4D, 0, 0, b"\x00\x00\x00\x05PAYLOAD_BYTES")
    cap_resp = make_ncsi_resp(0x16, 0, 0, b"\x00" * 40)
    clear_resp = make_ncsi_resp(0x00, 0, 0, b"")
    ncsi_seeds["mode3_raw"] = (
        bytes([3, 0, 0x07, 0, 0, 0, 2])
        + b"1,10\x0050\x0001020304\x00"
        + bytes([len(valid_resp)]) + valid_resp
    )
    ncsi_seeds["mode3_oem"] = (
        bytes([3, 1, 0x03, 0, 0, 0, 2])
        + b"12\x0000\x00ff\x00"
        + bytes([len(valid_resp)]) + valid_resp
    )
    ncsi_seeds["mode3_dump"] = (
        bytes([3, 2, 0x07, 0, 0, 0, 0])
        + b"0,8\x00"
        + bytes([len(dump_chunk)]) + dump_chunk
    )
    ncsi_seeds["mode3_discover"] = (
        bytes([3, 3, 0x03, 0, 0, 0, 0])
        + b"bad,mctp\x00"
        + bytes([len(clear_resp)]) + clear_resp
        + bytes([len(cap_resp)]) + cap_resp
    )
    write_zip(os.path.join(out_dir, "ncsi_fuzzer_seed_corpus.zip"), ncsi_seeds)


if __name__ == "__main__":
    main()
