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

#include <functional>

namespace sdeventplus
{

class Event
{
  public:
    static Event get_default()
    {
        return {};
    }

    void setIOHandler(const void* owner, std::function<void()> handler)
    {
        ioOwner = owner;
        ioHandler = std::move(handler);
    }

    void clearIOHandler(const void* owner)
    {
        if (ioOwner == owner)
        {
            ioOwner = nullptr;
            ioHandler = nullptr;
        }
    }

    void dispatchIO()
    {
        if (ioHandler)
        {
            auto fn = ioHandler;
            fn();
        }
    }

  private:
    const void* ioOwner = nullptr;
    std::function<void()> ioHandler;
};

} // namespace sdeventplus
