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
#include <sdbusplus/message/native_types.hpp>

#include <string>

namespace sdbusplus::xyz::openbmc_project::Network::Neighbor::server
{

class CreateStatic
{
  public:
    CreateStatic(bus_t&, const char*) {}
    virtual ~CreateStatic() = default;

    virtual sdbusplus::object_path neighbor(std::string ipAddress,
                                            std::string macAddress) = 0;
};

} // namespace sdbusplus::xyz::openbmc_project::Network::Neighbor::server
