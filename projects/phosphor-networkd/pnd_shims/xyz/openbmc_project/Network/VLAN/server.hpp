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

namespace sdbusplus::xyz::openbmc_project::Network::server
{

class VLAN
{
  public:
    VLAN(bus_t&, const char*) {}
    virtual ~VLAN() = default;

    virtual uint32_t id() const
    {
        return id_;
    }
    virtual uint32_t id(uint32_t value, bool skipSignal)
    {
        (void)skipSignal;
        id_ = value;
        return id_;
    }
    virtual uint32_t id(uint32_t value)
    {
        return id(value, false);
    }

  private:
    uint32_t id_ = 0;
};

} // namespace sdbusplus::xyz::openbmc_project::Network::server
