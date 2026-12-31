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

#include <string>
#include <utility>

namespace sdbusplus
{
namespace message
{

struct object_path
{
    std::string str;

    object_path() = default;
    object_path(std::string s) : str(std::move(s)) {}
    object_path(const char* s) : str(s ? s : "") {}

    operator std::string() const
    {
        return str;
    }

    bool operator==(const object_path& other) const = default;
};

struct message
{
    template <typename... Args>
    void append(Args&&...)
    {}
};

} // namespace message

using object_path = message::object_path;
using message_t = message::message;

} // namespace sdbusplus
