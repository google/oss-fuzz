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

#include "system_queries.hpp"

// Safe in-process stubs for kernel ioctl / netlink mutation helpers so fuzzing
// inside privileged containers never modifies host/container network devices.
namespace phosphor::network::system
{

EthInfo getEthInfo(stdplus::zstring_view)
{
    return EthInfo{.autoneg = true, .speed = 1000, .fullDuplex = true};
}

void setMTU(std::string_view, unsigned) {}

void setNICUp(std::string_view, bool) {}

bool deleteIPv4(unsigned)
{
    return true;
}

bool deleteIPv6(unsigned)
{
    return true;
}

void setIPV4Address(std::string_view, std::string_view, uint8_t) {}

void setIPV6Address(std::string_view, std::string_view, uint8_t) {}

void deleteIntf(unsigned) {}

bool deleteLinkLocalIPv4ViaNetlink(unsigned, const stdplus::SubnetAny&)
{
    return true;
}

} // namespace phosphor::network::system
