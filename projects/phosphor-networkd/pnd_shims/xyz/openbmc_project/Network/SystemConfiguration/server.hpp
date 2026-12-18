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

#include <string>
#include <utility>

namespace sdbusplus::xyz::openbmc_project::Network::server
{

class SystemConfiguration
{
  public:
    SystemConfiguration(bus_t&, const char*) {}
    virtual ~SystemConfiguration() = default;

    virtual std::string hostName() const
    {
        return hostName_;
    }
    virtual std::string hostName(std::string value, bool skipSignal)
    {
        (void)skipSignal;
        hostName_ = std::move(value);
        return hostName_;
    }
    virtual std::string hostName(std::string value)
    {
        return hostName(std::move(value), false);
    }

  private:
    std::string hostName_;
};

} // namespace sdbusplus::xyz::openbmc_project::Network::server
