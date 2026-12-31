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

#include <string>

namespace sdbusplus::xyz::openbmc_project::Certs::Error
{

class InvalidCertificate : public sdbusplus::exception_t
{
  public:
    const char* name() const noexcept override
    {
        return "xyz.openbmc_project.Certs.Error.InvalidCertificate";
    }
};

} // namespace sdbusplus::xyz::openbmc_project::Certs::Error

namespace phosphor::logging::xyz::openbmc_project::Certs
{

struct InvalidCertificate
{
    struct REASON
    {
        explicit REASON(const char*) {}
        explicit REASON(const std::string&) {}
    };
};

} // namespace phosphor::logging::xyz::openbmc_project::Certs
