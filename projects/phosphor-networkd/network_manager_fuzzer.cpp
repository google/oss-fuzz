// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

#include "config_parser.hpp"
#include "ethernet_interface.hpp"
#include "netlink.hpp"
#include "network_manager.hpp"
#include "rtnetlink.hpp"
#include "types.hpp"

#include <fuzzer/FuzzedDataProvider.h>
#include <linux/if_addr.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <sdbusplus/bus.hpp>
#include <stdplus/pinned.hpp>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace phosphor::network
{
class TestEthernetInterface
{
  public:
    static void fuzzDhcpAndVlan(EthernetInterface& intf, bool useV6,
                                uint8_t mask, bool deleteVlan)
    {
        auto& conf = useV6 ? intf.dhcp6Conf : intf.dhcp4Conf;
        if (conf)
        {
            (void)conf->dnsEnabled((mask & 1) != 0);
            (void)conf->domainEnabled((mask & 2) != 0);
            (void)conf->ntpEnabled((mask & 4) != 0);
            (void)conf->hostNameEnabled((mask & 8) != 0);
            (void)conf->sendHostNameEnabled((mask & 16) != 0);
        }
        if (deleteVlan && intf.vlan)
        {
            intf.vlan->delete_();
        }
    }
};
} // namespace phosphor::network

namespace phosphor::network::netlink
{
void fuzzHandleNetlinkMsg(Manager& m, const nlmsghdr& hdr,
                          std::string_view data);
}

namespace
{

namespace fs = std::filesystem;
using phosphor::network::AddressInfo;
using phosphor::network::DelayedExecutor;
using phosphor::network::EthernetInterface;
using phosphor::network::InterfaceInfo;
using phosphor::network::IP;
using phosphor::network::Manager;
using phosphor::network::NeighborInfo;
using phosphor::network::StaticGatewayInfo;

struct FuzzExecutor : DelayedExecutor
{
    std::function<void()> cb;
    bool scheduled = false;

    void schedule() override
    {
        scheduled = true;
    }

    void setCallback(std::function<void()>&& callback) override
    {
        cb = std::move(callback);
    }

    void runIfScheduled()
    {
        if (scheduled && cb)
        {
            scheduled = false;
            cb();
        }
    }
};

struct FuzzManager : Manager
{
    FuzzManager(stdplus::PinnedRef<sdbusplus::bus_t> bus,
                stdplus::PinnedRef<DelayedExecutor> reload,
                stdplus::zstring_view path, const fs::path& confDir) :
        Manager(bus, reload, path, confDir)
    {}

    using Manager::handleAdminState;
    using Manager::reset;
};

struct MgrScratchEnv
{
    fs::path baseDir;
    fs::path confDir;

    MgrScratchEnv()
    {
        std::error_code ec;
        fs::path root = "/tmp";
        if (fs::is_directory("/dev/shm", ec) &&
            ::access("/dev/shm", W_OK | X_OK) == 0)
        {
            root = "/dev/shm";
        }
        baseDir = root / ("pnd_mgr_fuzz_" + std::to_string(::getpid()));
        confDir = baseDir / "conf";
        fs::remove_all(baseDir, ec);
        fs::create_directories(confDir, ec);
    }

    ~MgrScratchEnv()
    {
        std::error_code ec;
        fs::remove_all(baseDir, ec);
    }

    void clean() const
    {
        std::error_code ec;
        fs::remove_all(confDir, ec);
        fs::create_directories(confDir, ec);
    }
};

struct MgrCleanGuard
{
    const MgrScratchEnv& env;
    explicit MgrCleanGuard(const MgrScratchEnv& e) : env(e)
    {
        env.clean();
    }
    ~MgrCleanGuard()
    {
        env.clean();
    }
};

std::string sanitizeIfName(const std::string& raw, unsigned fallbackIdx)
{
    std::string out;
    out.reserve(15);
    for (char c : raw)
    {
        if (out.size() >= 15)
        {
            break;
        }
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')
        {
            out.push_back(c);
        }
    }
    if (out.empty() || out == "." || out == "..")
    {
        return "eth" + std::to_string(fallbackIdx % 4);
    }
    return out;
}

EthernetInterface* pickInterface(FuzzManager& mgr, uint8_t selector)
{
    if (mgr.interfaces.empty())
    {
        return nullptr;
    }
    size_t idx = selector % mgr.interfaces.size();
    auto it = mgr.interfaces.begin();
    std::advance(it, idx);
    return it->second.get();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4)
    {
        return 0;
    }

    static const MgrScratchEnv env;
    MgrCleanGuard guard(env);

    FuzzedDataProvider fdp(data, size);

    // Optionally pre-populate a systemd .network config file for eth0 before
    // Manager creates the interface (exercises loadNameServers/loadNTPServers/
    // loadDomainName/getDHCPValue/getIPv6AcceptRA/getNicEnabled).
    if (fdp.ConsumeBool())
    {
        std::string preConf = fdp.ConsumeRandomLengthString(512);
        std::ofstream ofs(
            phosphor::network::config::pathForIntfConf(env.confDir, "eth0"),
            std::ios::binary | std::ios::trunc);
        ofs.write(preConf.data(), static_cast<std::streamsize>(preConf.size()));
    }

    stdplus::Pinned<sdbusplus::bus_t> bus(sdbusplus::bus::new_default());
    stdplus::Pinned<FuzzExecutor> executor;
    FuzzManager mgr(bus, executor, "/xyz/openbmc_project/network", env.confDir);

    // Bootstrap primary interface eth0 (idx=1) so every op can immediately
    // exercise EthernetInterface, DHCPConfiguration, IPAddress, Neighbor,
    // StaticGateway, VLAN, and rtnetlink_server paths.
    {
        InterfaceInfo eth0;
        eth0.type = ARPHRD_ETHER;
        eth0.idx = 1;
        eth0.flags = IFF_RUNNING;
        eth0.name = "eth0";
        eth0.mac = stdplus::EtherAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
        eth0.mtu = 1500;
        mgr.handleAdminState("configured", 1);
        mgr.addInterface(eth0);
    }

    const uint8_t numOps = fdp.ConsumeIntegralInRange<uint8_t>(1, 16);
    for (uint8_t step = 0; step < numOps && fdp.remaining_bytes() > 0; ++step)
    {
        const uint8_t op = fdp.ConsumeIntegralInRange<uint8_t>(0, 23);
        try
        {
            switch (op)
            {
                case 0:
                {
                    // Add / update an interface
                    unsigned idx = fdp.ConsumeIntegralInRange<unsigned>(1, 4);
                    InterfaceInfo info;
                    info.type = fdp.ConsumeBool() ? ARPHRD_ETHER : ARPHRD_LOOPBACK;
                    info.idx = idx;
                    info.flags = fdp.ConsumeBool() ? IFF_RUNNING : 0;
                    if (fdp.ConsumeBool())
                    {
                        info.name = "eth" + std::to_string(idx - 1);
                    }
                    else
                    {
                        info.name =
                            sanitizeIfName(fdp.ConsumeRandomLengthString(16), idx);
                    }
                    if (fdp.ConsumeBool())
                    {
                        info.mac = stdplus::EtherAddr{
                            0x02,
                            fdp.ConsumeIntegral<uint8_t>(),
                            fdp.ConsumeIntegral<uint8_t>(),
                            fdp.ConsumeIntegral<uint8_t>(),
                            fdp.ConsumeIntegral<uint8_t>(),
                            fdp.ConsumeIntegral<uint8_t>()};
                    }
                    if (fdp.ConsumeBool())
                    {
                        info.mtu = fdp.ConsumeIntegralInRange<unsigned>(68, 9000);
                    }
                    mgr.addInterface(info);
                    break;
                }
                case 1:
                {
                    // handleAdminState
                    unsigned idx = fdp.ConsumeIntegralInRange<unsigned>(1, 4);
                    static constexpr std::array<const char*, 5> states = {
                        "managed", "configured", "unmanaged", "initialized",
                        "linger"};
                    const char* st =
                        states[fdp.ConsumeIntegralInRange<size_t>(0, 4)];
                    mgr.handleAdminState(st, idx);
                    break;
                }
                case 2:
                {
                    // EthernetInterface::ip (create IPv4/IPv6 static address)
                    auto* intf = pickInterface(mgr, fdp.ConsumeIntegral<uint8_t>());
                    if (intf)
                    {
                        auto proto = fdp.ConsumeBool() ? IP::Protocol::IPv4
                                                       : IP::Protocol::IPv6;
                        std::string ipStr = fdp.ConsumeRandomLengthString(48);
                        uint8_t pfx = fdp.ConsumeIntegral<uint8_t>();
                        (void)intf->ip(proto, ipStr, pfx, "");
                    }
                    break;
                }
                case 3:
                {
                    // Delete an IPAddress & exercise read-only property guards
                    auto* intf = pickInterface(mgr, fdp.ConsumeIntegral<uint8_t>());
                    if (intf && !intf->addrs.empty())
                    {
                        auto* ipObj = intf->addrs.begin()->second.get();
                        try
                        {
                            (void)ipObj->address("1.2.3.4");
                        }
                        catch (...)
                        {}
                        try
                        {
                            (void)ipObj->prefixLength(24);
                        }
                        catch (...)
                        {}
                        try
                        {
                            (void)ipObj->gateway("1.2.3.1");
                        }
                        catch (...)
                        {}
                        try
                        {
                            (void)ipObj->type(IP::Protocol::IPv4);
                        }
                        catch (...)
                        {}
                        try
                        {
                            (void)ipObj->origin(IP::AddressOrigin::DHCP);
                        }
                        catch (...)
                        {}
                        ipObj->delete_();
                    }
                    break;
                }
                case 4:
                {
                    // EthernetInterface::neighbor
                    auto* intf = pickInterface(mgr, fdp.ConsumeIntegral<uint8_t>());
                    if (intf)
                    {
                        std::string ipStr = fdp.ConsumeRandomLengthString(48);
                        std::string macStr = fdp.ConsumeRandomLengthString(24);
                        (void)intf->neighbor(ipStr, macStr);
                    }
                    break;
                }
                case 5:
                {
                    // Delete a Neighbor & exercise read-only guards
                    auto* intf = pickInterface(mgr, fdp.ConsumeIntegral<uint8_t>());
                    if (intf && !intf->staticNeighbors.empty())
                    {
                        auto* nObj = intf->staticNeighbors.begin()->second.get();
                        try
                        {
                            (void)nObj->ipAddress("1.2.3.4");
                        }
                        catch (...)
                        {}
                        try
                        {
                            (void)nObj->macAddress("02:00:00:00:00:01");
                        }
                        catch (...)
                        {}
                        try
                        {
                            (void)nObj->state(
                                phosphor::network::Neighbor::State::Reachable);
                        }
                        catch (...)
                        {}
                        nObj->delete_();
                    }
                    break;
                }
                case 6:
                {
                    // EthernetInterface::staticGateway
                    auto* intf = pickInterface(mgr, fdp.ConsumeIntegral<uint8_t>());
                    if (intf)
                    {
                        auto proto = fdp.ConsumeBool() ? IP::Protocol::IPv4
                                                       : IP::Protocol::IPv6;
                        std::string gw = fdp.ConsumeRandomLengthString(48);
                        (void)intf->staticGateway(gw, proto);
                    }
                    break;
                }
                case 7:
                {
                    // Delete a StaticGateway & exercise read-only guards
                    auto* intf = pickInterface(mgr, fdp.ConsumeIntegral<uint8_t>());
                    if (intf && !intf->staticGateways.empty())
                    {
                        auto* gwObj = intf->staticGateways.begin()->second.get();
                        try
                        {
                            (void)gwObj->gateway("1.2.3.1");
                        }
                        catch (...)
                        {}
                        try
                        {
                            (void)gwObj->protocolType(IP::Protocol::IPv4);
                        }
                        catch (...)
                        {}
                        gwObj->delete_();
                    }
                    break;
                }
                case 8:
                {
                    // Create VLAN via Manager::vlan
                    std::string ifName = fdp.ConsumeBool()
                                             ? "eth0"
                                             : fdp.ConsumeRandomLengthString(16);
                    uint32_t vlanId = fdp.ConsumeIntegralInRange<uint32_t>(0, 4100);
                    (void)mgr.vlan(ifName, vlanId);
                    break;
                }
                case 9:
                {
                    // EthernetInterface::macAddress
                    auto* intf = pickInterface(mgr, fdp.ConsumeIntegral<uint8_t>());
                    if (intf)
                    {
                        (void)intf->macAddress(fdp.ConsumeRandomLengthString(24));
                    }
                    break;
                }
                case 10:
                {
                    // defaultGateway & defaultGateway6
                    auto* intf = pickInterface(mgr, fdp.ConsumeIntegral<uint8_t>());
                    if (intf)
                    {
                        if (fdp.ConsumeBool())
                        {
                            (void)intf->defaultGateway(
                                fdp.ConsumeRandomLengthString(48));
                        }
                        else
                        {
                            (void)intf->defaultGateway6(
                                fdp.ConsumeRandomLengthString(48));
                        }
                    }
                    break;
                }
                case 11:
                {
                    // staticNameServers / staticNTPServers / domainName / nameservers
                    auto* intf = pickInterface(mgr, fdp.ConsumeIntegral<uint8_t>());
                    if (intf)
                    {
                        uint8_t sub = fdp.ConsumeIntegralInRange<uint8_t>(0, 4);
                        std::vector<std::string> list;
                        uint8_t count = fdp.ConsumeIntegralInRange<uint8_t>(0, 3);
                        for (uint8_t i = 0; i < count; ++i)
                        {
                            list.push_back(fdp.ConsumeRandomLengthString(48));
                        }
                        if (sub == 0)
                        {
                            (void)intf->staticNameServers(std::move(list));
                        }
                        else if (sub == 1)
                        {
                            (void)intf->staticNTPServers(std::move(list));
                        }
                        else if (sub == 2)
                        {
                            (void)intf->domainName(std::move(list));
                        }
                        else if (sub == 3)
                        {
                            (void)intf->nameservers();
                        }
                        else
                        {
                            (void)intf->ntpServers(std::move(list));
                        }
                    }
                    break;
                }
                case 12:
                {
                    // DHCP / RA / NIC / MTU toggles
                    auto* intf = pickInterface(mgr, fdp.ConsumeIntegral<uint8_t>());
                    if (intf)
                    {
                        static constexpr std::array<EthernetInterface::DHCPConf, 6>
                            confs = {EthernetInterface::DHCPConf::both,
                                     EthernetInterface::DHCPConf::v4v6stateless,
                                     EthernetInterface::DHCPConf::v4,
                                     EthernetInterface::DHCPConf::v6,
                                     EthernetInterface::DHCPConf::v6stateless,
                                     EthernetInterface::DHCPConf::none};
                        (void)intf->dhcpEnabled(
                            confs[fdp.ConsumeIntegralInRange<size_t>(0, 5)]);
                        (void)intf->dhcpEnabled();
                        (void)intf->dhcp4(fdp.ConsumeBool());
                        (void)intf->dhcp6(fdp.ConsumeBool());
                        (void)intf->ipv6AcceptRA(fdp.ConsumeBool());
                        (void)intf->nicEnabled(fdp.ConsumeBool());
                        (void)intf->mtu(fdp.ConsumeIntegralInRange<size_t>(68, 9000));
                    }
                    break;
                }
                case 13:
                {
                    // Manager::addAddress / removeAddress
                    unsigned idx = fdp.ConsumeIntegralInRange<unsigned>(1, 4);
                    bool v4 = fdp.ConsumeBool();
                    stdplus::SubnetAny subnet =
                        v4 ? stdplus::SubnetAny(
                                 stdplus::In4Addr{10, 0, 0,
                                                  fdp.ConsumeIntegral<uint8_t>()},
                                 fdp.ConsumeIntegralInRange<uint8_t>(1, 31))
                           : stdplus::SubnetAny(
                                 stdplus::In6Addr{0x20, 0x01, 0x0d, 0xb8, 0, 0,
                                                  0, 0, 0, 0, 0, 0, 0, 0, 0,
                                                  fdp.ConsumeIntegral<uint8_t>()},
                                 fdp.ConsumeIntegralInRange<uint8_t>(1, 128));
                    AddressInfo ai{
                        .ifidx = idx,
                        .ifaddr = subnet,
                        .scope = fdp.ConsumeBool() ? uint8_t{RT_SCOPE_UNIVERSE}
                                                   : uint8_t{RT_SCOPE_LINK},
                        .flags = fdp.ConsumeIntegral<uint32_t>(),
                    };
                    if (fdp.ConsumeBool())
                    {
                        mgr.addAddress(ai);
                    }
                    else
                    {
                        mgr.removeAddress(ai);
                    }
                    break;
                }
                case 14:
                {
                    // Manager::addNeighbor / removeNeighbor
                    unsigned idx = fdp.ConsumeIntegralInRange<unsigned>(1, 4);
                    NeighborInfo ni;
                    ni.ifidx = idx;
                    ni.state = fdp.ConsumeBool() ? NUD_PERMANENT : NUD_REACHABLE;
                    ni.addr = stdplus::In4Addr{192, 168, 1,
                                               fdp.ConsumeIntegral<uint8_t>()};
                    if (fdp.ConsumeBool())
                    {
                        ni.mac = stdplus::EtherAddr{
                            0x02, 0x11, 0x22, 0x33, 0x44,
                            fdp.ConsumeIntegral<uint8_t>()};
                    }
                    if (fdp.ConsumeBool())
                    {
                        mgr.addNeighbor(ni);
                    }
                    else
                    {
                        mgr.removeNeighbor(ni);
                    }
                    break;
                }
                case 15:
                {
                    // Manager::addDefGw / removeDefGw
                    unsigned idx = fdp.ConsumeIntegralInRange<unsigned>(1, 4);
                    stdplus::InAnyAddr gw =
                        fdp.ConsumeBool()
                            ? stdplus::InAnyAddr(stdplus::In4Addr{
                                  192, 168, 1, fdp.ConsumeIntegral<uint8_t>()})
                            : stdplus::InAnyAddr(stdplus::In6Addr{
                                  fdp.ConsumeBool() ? uint8_t{0xfe} : uint8_t{0x20},
                                  fdp.ConsumeBool() ? uint8_t{0x80} : uint8_t{0x01},
                                  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                  fdp.ConsumeIntegral<uint8_t>()});
                    if (fdp.ConsumeBool())
                    {
                        mgr.addDefGw(idx, gw);
                    }
                    else
                    {
                        mgr.removeDefGw(idx, gw);
                    }
                    break;
                }
                case 16:
                {
                    // EthernetInterface::addStaticGateway directly
                    auto* intf = pickInterface(mgr, fdp.ConsumeIntegral<uint8_t>());
                    if (intf)
                    {
                        StaticGatewayInfo sg;
                        sg.ifidx = 1;
                        if (fdp.ConsumeBool())
                        {
                            sg.gateway = fdp.ConsumeRandomLengthString(40);
                        }
                        if (fdp.ConsumeBool())
                        {
                            uint8_t p = fdp.ConsumeIntegralInRange<uint8_t>(0, 2);
                            sg.protocol = (p == 0)   ? "IPv4"
                                          : (p == 1) ? "IPv6"
                                                     : "Bogus";
                        }
                        intf->addStaticGateway(sg);
                    }
                    break;
                }
                case 17:
                {
                    // EthernetInterface::deleteAll & Manager::writeToConfigurationFile
                    auto* intf = pickInterface(mgr, fdp.ConsumeIntegral<uint8_t>());
                    if (intf)
                    {
                        intf->deleteAll();
                    }
                    mgr.writeToConfigurationFile();
                    break;
                }
                case 18:
                {
                    // SystemConfiguration::hostName
                    (void)mgr.getSystemConf().hostName(
                        fdp.ConsumeRandomLengthString(64));
                    break;
                }
                case 19:
                {
                    // Run scheduled reload hooks (exercises reloadPreHooks/PostHooks)
                    executor.runIfScheduled();
                    break;
                }
                case 20:
                {
                    // Manager::reset
                    mgr.reset();
                    break;
                }
                case 21:
                {
                    // Remove interface by matching idx only (avoiding desync abort)
                    unsigned idx = fdp.ConsumeIntegralInRange<unsigned>(1, 4);
                    InterfaceInfo info;
                    info.type = ARPHRD_ETHER;
                    info.idx = idx;
                    mgr.removeInterface(info);
                    break;
                }
                case 22:
                {
                    // Feed fuzzed rtnetlink message through rtnetlink_server::handler()
                    // (excluding RTM_NEWLINK/RTM_DELLINK so interface filenames stay
                    // strictly inside confDir and avoid desync abort).
                    static constexpr std::array<uint16_t, 7> types = {
                        RTM_NEWADDR, RTM_DELADDR, RTM_NEWROUTE, RTM_DELROUTE,
                        RTM_NEWNEIGH, RTM_DELNEIGH, 0xFFFF};
                    nlmsghdr hdr{};
                    hdr.nlmsg_type =
                        types[fdp.ConsumeIntegralInRange<size_t>(0, 6)];
                    std::string payload = fdp.ConsumeRandomLengthString(128);
                    hdr.nlmsg_len = static_cast<uint32_t>(
                        NLMSG_HDRLEN + payload.size());
                    phosphor::network::netlink::fuzzHandleNetlinkMsg(
                        mgr, hdr, payload);
                    break;
                }
                case 23:
                {
                    // DHCPConfiguration (v4/v6) setters & VLAN delete_
                    auto* intf = pickInterface(mgr, fdp.ConsumeIntegral<uint8_t>());
                    if (intf)
                    {
                        bool useV6 = fdp.ConsumeBool();
                        uint8_t mask = fdp.ConsumeIntegral<uint8_t>();
                        bool delVlan = fdp.ConsumeBool();
                        phosphor::network::TestEthernetInterface::
                            fuzzDhcpAndVlan(*intf, useV6, mask, delVlan);
                    }
                    break;
                }
            }
        }
        catch (const std::exception&)
        {}
    }

    executor.runIfScheduled();
    return 0;
}
