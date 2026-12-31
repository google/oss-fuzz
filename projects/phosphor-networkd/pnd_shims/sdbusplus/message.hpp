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
#include <sdbusplus/message/native_types.hpp>

#include <string>
#include <utility>

namespace sdbusplus
{
namespace message
{

struct message
{
    std::string pathStr;
    bool valid = true;

    explicit operator bool() const noexcept
    {
        return valid;
    }

    const char* get_path() const noexcept
    {
        return pathStr.c_str();
    }

    template <typename... Args>
    void append(Args&&...)
    {}

    template <typename... Args>
    void read(Args&&...)
    {}

    template <typename T>
    T unpack()
    {
        return T{};
    }

    message call() const
    {
        return {};
    }
};

} // namespace message

using message_t = message::message;

} // namespace sdbusplus
