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

#include <sdeventplus/event.hpp>

#include <cstdint>
#include <functional>
#include <utility>

namespace sdeventplus::source
{

class IO
{
  public:
    using Callback = std::function<void(IO&, int, uint32_t)>;

    IO(Event& ev, int fdIn, uint32_t eventsIn, Callback&& cb) :
        eventRef(ev), fd(fdIn), events(eventsIn), callback(std::move(cb))
    {
        eventRef.setIOHandler(this, [this]() {
            if (callback)
            {
                callback(*this, fd, events);
            }
        });
    }

    ~IO()
    {
        eventRef.clearIOHandler(this);
    }

    IO(const IO&) = delete;
    IO& operator=(const IO&) = delete;

  private:
    Event& eventRef;
    int fd;
    uint32_t events;
    Callback callback;
};

} // namespace sdeventplus::source
