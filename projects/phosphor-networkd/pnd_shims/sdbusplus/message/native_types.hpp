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
#include <string_view>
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
    object_path(std::string_view s) : str(s) {}

    const std::string& string() const noexcept
    {
        return str;
    }

    const char* c_str() const noexcept
    {
        return str.c_str();
    }

    operator std::string() const
    {
        return str;
    }

    object_path& operator/=(std::string_view child)
    {
        if (!str.empty() && str.back() == '/')
        {
            str.append(child);
        }
        else
        {
            str.push_back('/');
            str.append(child);
        }
        return *this;
    }

    object_path operator/(std::string_view child) const
    {
        object_path res = *this;
        res /= child;
        return res;
    }

    object_path parent_path() const
    {
        auto pos = str.rfind('/');
        if (pos == std::string::npos || pos == 0)
        {
            return object_path("/");
        }
        return object_path(str.substr(0, pos));
    }

    bool operator==(const object_path& other) const = default;
};

} // namespace message

using object_path = message::object_path;

} // namespace sdbusplus
