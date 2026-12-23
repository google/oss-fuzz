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

#pragma once

#include <sdbusplus/bus.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace sdbusplus::xyz::openbmc_project::Network::server
{

class EthernetInterface
{
  public:
    enum class DHCPConf
    {
        both,
        v4v6stateless,
        v4,
        v6,
        v6stateless,
        none,
    };

    EthernetInterface(bus_t&, const char*) {}
    virtual ~EthernetInterface() = default;

    virtual std::string interfaceName() const
    {
        return interfaceName_;
    }
    virtual std::string interfaceName(std::string value, bool skipSignal)
    {
        (void)skipSignal;
        interfaceName_ = std::move(value);
        return interfaceName_;
    }
    virtual std::string interfaceName(std::string value)
    {
        return interfaceName(std::move(value), false);
    }

    virtual uint32_t speed() const
    {
        return speed_;
    }
    virtual uint32_t speed(uint32_t value, bool skipSignal)
    {
        (void)skipSignal;
        speed_ = value;
        return speed_;
    }
    virtual uint32_t speed(uint32_t value)
    {
        return speed(value, false);
    }

    virtual bool autoNeg() const
    {
        return autoNeg_;
    }
    virtual bool autoNeg(bool value, bool skipSignal)
    {
        (void)skipSignal;
        autoNeg_ = value;
        return autoNeg_;
    }
    virtual bool autoNeg(bool value)
    {
        return autoNeg(value, false);
    }

    virtual bool fullDuplex() const
    {
        return fullDuplex_;
    }
    virtual bool fullDuplex(bool value, bool skipSignal)
    {
        (void)skipSignal;
        fullDuplex_ = value;
        return fullDuplex_;
    }
    virtual bool fullDuplex(bool value)
    {
        return fullDuplex(value, false);
    }

    virtual std::vector<std::string> domainName() const
    {
        return domainName_;
    }
    virtual std::vector<std::string> domainName(std::vector<std::string> value,
                                                bool skipSignal)
    {
        (void)skipSignal;
        domainName_ = std::move(value);
        return domainName_;
    }
    virtual std::vector<std::string> domainName(std::vector<std::string> value)
    {
        return domainName(std::move(value), false);
    }

    virtual DHCPConf dhcpEnabled() const
    {
        return dhcpEnabled_;
    }
    virtual DHCPConf dhcpEnabled(DHCPConf value, bool skipSignal)
    {
        (void)skipSignal;
        dhcpEnabled_ = value;
        return dhcpEnabled_;
    }
    virtual DHCPConf dhcpEnabled(DHCPConf value)
    {
        return dhcpEnabled(value, false);
    }

    virtual bool dhcp4() const
    {
        return dhcp4_;
    }
    virtual bool dhcp4(bool value, bool skipSignal)
    {
        (void)skipSignal;
        dhcp4_ = value;
        return dhcp4_;
    }
    virtual bool dhcp4(bool value)
    {
        return dhcp4(value, false);
    }

    virtual bool dhcp6() const
    {
        return dhcp6_;
    }
    virtual bool dhcp6(bool value, bool skipSignal)
    {
        (void)skipSignal;
        dhcp6_ = value;
        return dhcp6_;
    }
    virtual bool dhcp6(bool value)
    {
        return dhcp6(value, false);
    }

    virtual bool ipv6AcceptRA() const
    {
        return ipv6AcceptRA_;
    }
    virtual bool ipv6AcceptRA(bool value, bool skipSignal)
    {
        (void)skipSignal;
        ipv6AcceptRA_ = value;
        return ipv6AcceptRA_;
    }
    virtual bool ipv6AcceptRA(bool value)
    {
        return ipv6AcceptRA(value, false);
    }

    virtual bool nicEnabled() const
    {
        return nicEnabled_;
    }
    virtual bool nicEnabled(bool value, bool skipSignal)
    {
        (void)skipSignal;
        nicEnabled_ = value;
        return nicEnabled_;
    }
    virtual bool nicEnabled(bool value)
    {
        return nicEnabled(value, false);
    }

    virtual bool linkUp() const
    {
        return linkUp_;
    }
    virtual bool linkUp(bool value, bool skipSignal)
    {
        (void)skipSignal;
        linkUp_ = value;
        return linkUp_;
    }
    virtual bool linkUp(bool value)
    {
        return linkUp(value, false);
    }

    virtual size_t mtu() const
    {
        return mtu_;
    }
    virtual size_t mtu(size_t value, bool skipSignal)
    {
        (void)skipSignal;
        mtu_ = value;
        return mtu_;
    }
    virtual size_t mtu(size_t value)
    {
        return mtu(value, false);
    }

    virtual std::vector<std::string> nameservers() const
    {
        return nameservers_;
    }
    virtual std::vector<std::string> nameservers(std::vector<std::string> value,
                                                 bool skipSignal)
    {
        (void)skipSignal;
        nameservers_ = std::move(value);
        return nameservers_;
    }
    virtual std::vector<std::string> nameservers(std::vector<std::string> value)
    {
        return nameservers(std::move(value), false);
    }

    virtual std::vector<std::string> staticNameServers() const
    {
        return staticNameServers_;
    }
    virtual std::vector<std::string> staticNameServers(
        std::vector<std::string> value, bool skipSignal)
    {
        (void)skipSignal;
        staticNameServers_ = std::move(value);
        return staticNameServers_;
    }
    virtual std::vector<std::string> staticNameServers(
        std::vector<std::string> value)
    {
        return staticNameServers(std::move(value), false);
    }

    virtual std::vector<std::string> ntpServers() const
    {
        return ntpServers_;
    }
    virtual std::vector<std::string> ntpServers(std::vector<std::string> value,
                                                bool skipSignal)
    {
        (void)skipSignal;
        ntpServers_ = std::move(value);
        return ntpServers_;
    }
    virtual std::vector<std::string> ntpServers(std::vector<std::string> value)
    {
        return ntpServers(std::move(value), false);
    }

    virtual std::vector<std::string> staticNTPServers() const
    {
        return staticNTPServers_;
    }
    virtual std::vector<std::string> staticNTPServers(
        std::vector<std::string> value, bool skipSignal)
    {
        (void)skipSignal;
        staticNTPServers_ = std::move(value);
        return staticNTPServers_;
    }
    virtual std::vector<std::string> staticNTPServers(
        std::vector<std::string> value)
    {
        return staticNTPServers(std::move(value), false);
    }

    virtual std::string defaultGateway() const
    {
        return defaultGateway_;
    }
    virtual std::string defaultGateway(std::string value, bool skipSignal)
    {
        (void)skipSignal;
        defaultGateway_ = std::move(value);
        return defaultGateway_;
    }
    virtual std::string defaultGateway(std::string value)
    {
        return defaultGateway(std::move(value), false);
    }

    virtual std::string defaultGateway6() const
    {
        return defaultGateway6_;
    }
    virtual std::string defaultGateway6(std::string value, bool skipSignal)
    {
        (void)skipSignal;
        defaultGateway6_ = std::move(value);
        return defaultGateway6_;
    }
    virtual std::string defaultGateway6(std::string value)
    {
        return defaultGateway6(std::move(value), false);
    }

    virtual bool emitLLDP() const
    {
        return emitLLDP_;
    }
    virtual bool emitLLDP(bool value, bool skipSignal)
    {
        (void)skipSignal;
        emitLLDP_ = value;
        return emitLLDP_;
    }
    virtual bool emitLLDP(bool value)
    {
        return emitLLDP(value, false);
    }

  private:
    std::string interfaceName_;
    uint32_t speed_ = 0;
    bool autoNeg_ = false;
    bool fullDuplex_ = false;
    std::vector<std::string> domainName_;
    DHCPConf dhcpEnabled_ = DHCPConf::none;
    bool dhcp4_ = false;
    bool dhcp6_ = false;
    bool ipv6AcceptRA_ = false;
    bool nicEnabled_ = false;
    bool linkUp_ = false;
    size_t mtu_ = 0;
    std::vector<std::string> nameservers_;
    std::vector<std::string> staticNameServers_;
    std::vector<std::string> ntpServers_;
    std::vector<std::string> staticNTPServers_;
    std::string defaultGateway_;
    std::string defaultGateway6_;
    bool emitLLDP_ = false;
};

} // namespace sdbusplus::xyz::openbmc_project::Network::server
