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

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace sdbusplus::xyz::openbmc_project::Certs::server
{

class Certificate
{
  public:
    Certificate(bus_t&, const char*) {}
    virtual ~Certificate() = default;

    std::string certificateString() const
    {
        return certificateString_;
    }
    std::string certificateString(std::string value)
    {
        certificateString_ = std::move(value);
        return certificateString_;
    }

    std::vector<std::string> keyUsage() const
    {
        return keyUsage_;
    }
    std::vector<std::string> keyUsage(std::vector<std::string> value)
    {
        keyUsage_ = std::move(value);
        return keyUsage_;
    }

    std::string issuer() const
    {
        return issuer_;
    }
    std::string issuer(std::string value)
    {
        issuer_ = std::move(value);
        return issuer_;
    }

    std::string subject() const
    {
        return subject_;
    }
    std::string subject(std::string value)
    {
        subject_ = std::move(value);
        return subject_;
    }

    uint64_t validNotAfter() const
    {
        return validNotAfter_;
    }
    uint64_t validNotAfter(uint64_t value)
    {
        validNotAfter_ = value;
        return validNotAfter_;
    }

    uint64_t validNotBefore() const
    {
        return validNotBefore_;
    }
    uint64_t validNotBefore(uint64_t value)
    {
        validNotBefore_ = value;
        return validNotBefore_;
    }

  private:
    std::string certificateString_;
    std::vector<std::string> keyUsage_;
    std::string issuer_;
    std::string subject_;
    uint64_t validNotAfter_ = 0;
    uint64_t validNotBefore_ = 0;
};

} // namespace sdbusplus::xyz::openbmc_project::Certs::server
