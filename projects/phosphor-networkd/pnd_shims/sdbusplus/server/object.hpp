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

namespace sdbusplus::server
{

template <typename... Args>
class object_t : public Args...
{
  public:
    enum class action
    {
        emit_object_added,
        defer_emit,
        emit_no_signals,
    };

    object_t(bus_t& bus, const char* path,
             action = action::emit_object_added) : Args(bus, path)...
    {}

    object_t(bus_t& bus, const object_path& path,
             action = action::emit_object_added) : Args(bus, path.c_str())...
    {}

    virtual ~object_t() = default;

    void emit_object_added() {}
};

} // namespace sdbusplus::server
