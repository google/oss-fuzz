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

namespace sdbusplus::xyz::openbmc_project::Network::server
{

class DHCPConfiguration
{
  public:
    DHCPConfiguration(bus_t&, const char*) {}
    virtual ~DHCPConfiguration() = default;

    virtual bool dnsEnabled() const
    {
        return dnsEnabled_;
    }
    virtual bool dnsEnabled(bool value, bool skipSignal)
    {
        (void)skipSignal;
        dnsEnabled_ = value;
        return dnsEnabled_;
    }
    virtual bool dnsEnabled(bool value)
    {
        return dnsEnabled(value, false);
    }

    virtual bool domainEnabled() const
    {
        return domainEnabled_;
    }
    virtual bool domainEnabled(bool value, bool skipSignal)
    {
        (void)skipSignal;
        domainEnabled_ = value;
        return domainEnabled_;
    }
    virtual bool domainEnabled(bool value)
    {
        return domainEnabled(value, false);
    }

    virtual bool ntpEnabled() const
    {
        return ntpEnabled_;
    }
    virtual bool ntpEnabled(bool value, bool skipSignal)
    {
        (void)skipSignal;
        ntpEnabled_ = value;
        return ntpEnabled_;
    }
    virtual bool ntpEnabled(bool value)
    {
        return ntpEnabled(value, false);
    }

    virtual bool hostNameEnabled() const
    {
        return hostNameEnabled_;
    }
    virtual bool hostNameEnabled(bool value, bool skipSignal)
    {
        (void)skipSignal;
        hostNameEnabled_ = value;
        return hostNameEnabled_;
    }
    virtual bool hostNameEnabled(bool value)
    {
        return hostNameEnabled(value, false);
    }

    virtual bool sendHostNameEnabled() const
    {
        return sendHostNameEnabled_;
    }
    virtual bool sendHostNameEnabled(bool value, bool skipSignal)
    {
        (void)skipSignal;
        sendHostNameEnabled_ = value;
        return sendHostNameEnabled_;
    }
    virtual bool sendHostNameEnabled(bool value)
    {
        return sendHostNameEnabled(value, false);
    }

  private:
    bool dnsEnabled_ = false;
    bool domainEnabled_ = false;
    bool ntpEnabled_ = false;
    bool hostNameEnabled_ = false;
    bool sendHostNameEnabled_ = false;
};

} // namespace sdbusplus::xyz::openbmc_project::Network::server
