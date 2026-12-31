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

namespace lg2
{

struct flag
{
    constexpr flag operator|(flag) const noexcept
    {
        return {};
    }
};

inline constexpr flag bin{}, dec{}, field8{}, field16{}, field32{}, field64{},
    floating{}, hex{}, signed_val{}, str{}, unsigned_val{};

template <typename... Args>
inline void emergency(const char*, Args&&...)
{}
template <typename... Args>
inline void alert(const char*, Args&&...)
{}
template <typename... Args>
inline void critical(const char*, Args&&...)
{}
template <typename... Args>
inline void error(const char*, Args&&...)
{}
template <typename... Args>
inline void warning(const char*, Args&&...)
{}
template <typename... Args>
inline void notice(const char*, Args&&...)
{}
template <typename... Args>
inline void info(const char*, Args&&...)
{}
template <typename... Args>
inline void debug(const char*, Args&&...)
{}

} // namespace lg2
