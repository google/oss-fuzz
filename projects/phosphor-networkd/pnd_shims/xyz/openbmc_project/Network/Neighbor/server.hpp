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

#include <string>
#include <utility>

namespace sdbusplus::xyz::openbmc_project::Network::server
{

class Neighbor
{
  public:
    enum class State
    {
        Incomplete,
        Reachable,
        Stale,
        Delay,
        Probe,
        Failed,
        NoARP,
        Permanent,
    };

    Neighbor(bus_t&, const char*) {}
    virtual ~Neighbor() = default;

    virtual std::string ipAddress() const
    {
        return ipAddress_;
    }
    virtual std::string ipAddress(std::string value, bool skipSignal)
    {
        (void)skipSignal;
        ipAddress_ = std::move(value);
        return ipAddress_;
    }
    virtual std::string ipAddress(std::string value)
    {
        return ipAddress(std::move(value), false);
    }

    virtual std::string macAddress() const
    {
        return macAddress_;
    }
    virtual std::string macAddress(std::string value, bool skipSignal)
    {
        (void)skipSignal;
        macAddress_ = std::move(value);
        return macAddress_;
    }
    virtual std::string macAddress(std::string value)
    {
        return macAddress(std::move(value), false);
    }

    virtual State state() const
    {
        return state_;
    }
    virtual State state(State value, bool skipSignal)
    {
        (void)skipSignal;
        state_ = value;
        return state_;
    }
    virtual State state(State value)
    {
        return state(value, false);
    }

  private:
    std::string ipAddress_;
    std::string macAddress_;
    State state_ = State::Incomplete;
};

} // namespace sdbusplus::xyz::openbmc_project::Network::server
