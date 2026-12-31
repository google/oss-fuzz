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

#include <functional>
#include <string>
#include <utility>

namespace sdbusplus
{
namespace bus::match
{

class match
{
  public:
    using callback_t = std::function<void(message_t&)>;

    match(bus_t&, const char*, callback_t cb) : callback(std::move(cb)) {}
    match(bus_t&, const std::string&, callback_t cb) : callback(std::move(cb)) {}

    void trigger(message_t& m)
    {
        if (callback)
        {
            callback(m);
        }
    }

  private:
    callback_t callback;
};

} // namespace bus::match

using match = bus::match::match;
using match_t = bus::match::match;

namespace match_rules
{
inline std::string interface(const std::string& s)
{
    return "interface='" + s + "',";
}
inline std::string member(const std::string& s)
{
    return "member='" + s + "',";
}
inline std::string path(const std::string& s)
{
    return "path='" + s + "',";
}
namespace type
{
inline std::string signal()
{
    return "type='signal',";
}
} // namespace type
} // namespace match_rules

} // namespace sdbusplus
