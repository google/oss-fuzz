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
#include <sdeventplus/source/base.hpp>

#include <csignal>
#include <functional>
#include <sys/types.h>
#include <sys/wait.h>
#include <utility>

namespace sdeventplus::source
{

class Child
{
  public:
    using Callback = std::function<void(Child&, const siginfo_t*)>;

    Child(Event&, pid_t, int, Callback&& cb) : callback(std::move(cb)) {}

    void set_enabled(Enabled) {}

  private:
    Callback callback;
};

} // namespace sdeventplus::source
