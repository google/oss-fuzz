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

#include <sdbusplus/exception.hpp>
#include <sdbusplus/message.hpp>

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace sdbusplus
{
namespace bus
{

class bus
{
  public:
    message_t new_method_call(const char*, const char* path, const char*,
                              const char*)
    {
        message_t m;
        if (path)
        {
            m.pathStr = path;
        }
        return m;
    }

    message_t call(const message_t&)
    {
        return {};
    }

    void call_noreply(const message_t&) {}
};

inline bus new_default()
{
    return {};
}

} // namespace bus

using bus_t = bus::bus;

} // namespace sdbusplus
