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

namespace sdbusplus::xyz::openbmc_project::Common::Error
{

class InternalFailure : public sdbusplus::exception_t
{
  public:
    const char* name() const noexcept override
    {
        return "xyz.openbmc_project.Common.Error.InternalFailure";
    }
};

class InvalidArgument : public sdbusplus::exception_t
{
  public:
    const char* name() const noexcept override
    {
        return "xyz.openbmc_project.Common.Error.InvalidArgument";
    }
};

class NotAllowed : public sdbusplus::exception_t
{
  public:
    const char* name() const noexcept override
    {
        return "xyz.openbmc_project.Common.Error.NotAllowed";
    }
};

class ResourceNotFound : public sdbusplus::exception_t
{
  public:
    const char* name() const noexcept override
    {
        return "xyz.openbmc_project.Common.Error.ResourceNotFound";
    }
};

} // namespace sdbusplus::xyz::openbmc_project::Common::Error

namespace phosphor::logging::xyz::openbmc_project::Common
{

struct NotAllowed
{
    struct REASON
    {
        explicit REASON(const char*) {}
        explicit REASON(const std::string&) {}
    };
};

struct InvalidArgument
{
    struct ARGUMENT_NAME
    {
        explicit ARGUMENT_NAME(const char*) {}
        explicit ARGUMENT_NAME(const std::string&) {}
    };
    struct ARGUMENT_VALUE
    {
        explicit ARGUMENT_VALUE(const char*) {}
        explicit ARGUMENT_VALUE(const std::string&) {}
    };
};

struct ResourceNotFound
{
    struct RESOURCE
    {
        explicit RESOURCE(const char*) {}
        explicit RESOURCE(const std::string&) {}
    };
};

} // namespace phosphor::logging::xyz::openbmc_project::Common
