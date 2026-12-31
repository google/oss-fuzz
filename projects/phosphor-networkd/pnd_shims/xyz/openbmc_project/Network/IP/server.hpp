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

#include <cstdint>
#include <string>
#include <utility>

namespace sdbusplus::xyz::openbmc_project::Network::server
{

class IP
{
  public:
    enum class Protocol
    {
        IPv4,
        IPv6,
    };

    enum class AddressOrigin
    {
        Static,
        DHCP,
        LinkLocal,
        SLAAC,
    };

    IP(bus_t&, const char*) {}
    virtual ~IP() = default;

    virtual std::string address() const
    {
        return address_;
    }
    virtual std::string address(std::string value, bool skipSignal)
    {
        (void)skipSignal;
        address_ = std::move(value);
        return address_;
    }
    virtual std::string address(std::string value)
    {
        return address(std::move(value), false);
    }

    virtual uint8_t prefixLength() const
    {
        return prefixLength_;
    }
    virtual uint8_t prefixLength(uint8_t value, bool skipSignal)
    {
        (void)skipSignal;
        prefixLength_ = value;
        return prefixLength_;
    }
    virtual uint8_t prefixLength(uint8_t value)
    {
        return prefixLength(value, false);
    }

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

    virtual Protocol type() const
    {
        return type_;
    }
    virtual Protocol type(Protocol value, bool skipSignal)
    {
        (void)skipSignal;
        type_ = value;
        return type_;
    }
    virtual Protocol type(Protocol value)
    {
        return type(value, false);
    }

    virtual AddressOrigin origin() const
    {
        return origin_;
    }
    virtual AddressOrigin origin(AddressOrigin value, bool skipSignal)
    {
        (void)skipSignal;
        origin_ = value;
        return origin_;
    }
    virtual AddressOrigin origin(AddressOrigin value)
    {
        return origin(value, false);
    }

  private:
    std::string address_;
    uint8_t prefixLength_ = 0;
    std::string gateway_;
    Protocol type_ = Protocol::IPv4;
    AddressOrigin origin_ = AddressOrigin::Static;
};

} // namespace sdbusplus::xyz::openbmc_project::Network::server
