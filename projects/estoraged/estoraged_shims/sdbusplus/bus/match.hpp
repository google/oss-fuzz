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

#ifndef SHIM_SDBUSPLUS_BUS_MATCH_HPP
#define SHIM_SDBUSPLUS_BUS_MATCH_HPP

#include <sdbusplus/bus.hpp>
#include <sdbusplus/message.hpp>

#include <functional>
#include <string>
#include <string_view>

namespace sdbusplus {
namespace bus {
namespace match {

namespace rules {
inline std::string interfacesAddedAtPath(std::string_view p) {
  return "interfacesAdded:" + std::string(p);
}
inline std::string interfacesRemovedAtPath(std::string_view p) {
  return "interfacesRemoved:" + std::string(p);
}
}  // namespace rules

class match {
 public:
  match(bus_t&, const std::string&, std::function<void(message_t&)>) {}
};

}  // namespace match

using match_t = match::match;

}  // namespace bus

using match = bus::match::match;

}  // namespace sdbusplus

#endif  // SHIM_SDBUSPLUS_BUS_MATCH_HPP
