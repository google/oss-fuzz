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
#include <sdbusplus/message.hpp>

#include <string>
#include <vector>

namespace sdbusplus::xyz::openbmc_project::Certs::server
{

class ReplaceAll
{
  public:
    ReplaceAll(bus_t&, const char*) {}
    virtual ~ReplaceAll() = default;

    virtual std::vector<sdbusplus::object_path> replaceAll(
        std::string path) = 0;
};

} // namespace sdbusplus::xyz::openbmc_project::Certs::server
