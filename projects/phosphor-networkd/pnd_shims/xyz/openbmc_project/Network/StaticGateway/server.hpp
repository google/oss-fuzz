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
#include <xyz/openbmc_project/Network/IP/server.hpp>

#include <string>
#include <utility>

namespace sdbusplus::xyz::openbmc_project::Network::server
{

class StaticGateway
{
  public:
    StaticGateway(bus_t&, const char*) {}
    virtual ~StaticGateway() = default;

    virtual std::string gateway() const
    {
        return gateway_;
    }
    virtual std::string gateway(std::string value, bool skipSignal)
    {
        (void)skipSignal;
        gateway_ = std::move(value);
        return gateway_;
    }
    virtual std::string gateway(std::string value)
    {
        return gateway(std::move(value), false);
    }

    virtual IP::Protocol protocolType() const
    {
        return protocolType_;
    }
    virtual IP::Protocol protocolType(IP::Protocol value, bool skipSignal)
    {
        (void)skipSignal;
        protocolType_ = value;
        return protocolType_;
    }
    virtual IP::Protocol protocolType(IP::Protocol value)
    {
        return protocolType(value, false);
    }

  private:
    std::string gateway_;
    IP::Protocol protocolType_ = IP::Protocol::IPv4;
};

} // namespace sdbusplus::xyz::openbmc_project::Network::server
