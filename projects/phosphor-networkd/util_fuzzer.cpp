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

#include "types.hpp"
#include "util.hpp"

#include <fuzzer/FuzzedDataProvider.h>
#include <stdplus/net/addr/hostname.hpp>
#include <stdplus/str/conv.hpp>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace
{

void fuzzStdplusParsers(std::string_view sv)
{
    try
    {
        auto ip4 = stdplus::fromStr<stdplus::In4Addr>(sv);
        (void)stdplus::toStr(ip4);
    }
    catch (...)
    {}

    try
    {
        auto ip6 = stdplus::fromStr<stdplus::In6Addr>(sv);
        (void)stdplus::toStr(ip6);
    }
    catch (...)
    {}

    try
    {
        auto anyIp = stdplus::fromStr<stdplus::InAnyAddr>(sv);
        (void)stdplus::toStr(anyIp);
    }
    catch (...)
    {}

    try
    {
        auto mac = stdplus::fromStr<stdplus::EtherAddr>(sv);
        (void)stdplus::toStr(mac);
    }
    catch (...)
    {}

    try
    {
        auto sub = stdplus::fromStr<stdplus::SubnetAny>(sv);
        (void)stdplus::toStr(sub);
    }
    catch (...)
    {}

    try
    {
        auto host = stdplus::fromStr<stdplus::Hostname>(sv);
        (void)stdplus::toStr(host);
    }
    catch (...)
    {}
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
    {
        return 0;
    }

    const uint8_t mode = data[0] % 7;
    const uint8_t* body = data + 1;
    const size_t bodySize = size - 1;
    std::string bodyStr(reinterpret_cast<const char*>(body), bodySize);

    switch (mode)
    {
        case 0:
        {
            // addrFromBuf across address families + isIPv6LinkLocal
            FuzzedDataProvider fdp(body, bodySize);
            int family = fdp.PickValueInArray(
                {AF_INET, AF_INET6, AF_UNSPEC, AF_PACKET, AF_NETLINK, 999});
            std::string buf = fdp.ConsumeRemainingBytesAsString();
            try
            {
                auto addr = phosphor::network::addrFromBuf(family, buf);
                (void)stdplus::toStr(addr);
            }
            catch (...)
            {}
            if (buf.size() >= sizeof(stdplus::In6Addr))
            {
                stdplus::In6Addr in6;
                std::memcpy(&in6, buf.data(), sizeof(in6));
                (void)phosphor::network::isIPv6LinkLocal(in6);
                (void)stdplus::toStr(in6);
            }
            break;
        }
        case 1:
        {
            // interfaceToUbootEthAddr
            (void)phosphor::network::interfaceToUbootEthAddr(bodyStr);
            break;
        }
        case 2:
        {
            // parseInterfaces
            (void)phosphor::network::internal::parseInterfaces(bodyStr);
            break;
        }
        case 3:
        {
            // isValidNtpServer & isHostnameValid
            (void)phosphor::network::internal::isValidNtpServer(bodyStr);
            (void)phosphor::network::internal::isHostnameValid(bodyStr);
            break;
        }
        case 4:
        {
            // stdplus address/MAC/subnet/hostname string parsers
            fuzzStdplusParsers(bodyStr);
            break;
        }
        case 5:
        {
            // Exercise multiple parsers directly on the same raw string
            (void)phosphor::network::interfaceToUbootEthAddr(bodyStr);
            (void)phosphor::network::internal::parseInterfaces(bodyStr);
            (void)phosphor::network::internal::isValidNtpServer(bodyStr);
            (void)phosphor::network::internal::isHostnameValid(bodyStr);
            fuzzStdplusParsers(bodyStr);
            break;
        }
        case 6:
        default:
        {
            // FuzzedDataProvider split exercising all functions in one call
            FuzzedDataProvider fdp(body, bodySize);
            int family = fdp.PickValueInArray({AF_INET, AF_INET6, AF_UNSPEC});
            std::string buf = fdp.ConsumeRandomLengthString(20);
            try
            {
                auto addr = phosphor::network::addrFromBuf(family, buf);
                (void)stdplus::toStr(addr);
            }
            catch (...)
            {}
            if (fdp.remaining_bytes() >= sizeof(stdplus::In6Addr))
            {
                auto raw = fdp.ConsumeBytes<uint8_t>(sizeof(stdplus::In6Addr));
                stdplus::In6Addr in6;
                std::memcpy(&in6, raw.data(), sizeof(in6));
                (void)phosphor::network::isIPv6LinkLocal(in6);
            }
            (void)phosphor::network::interfaceToUbootEthAddr(
                fdp.ConsumeRandomLengthString(32));
            (void)phosphor::network::internal::parseInterfaces(
                fdp.ConsumeRandomLengthString(64));
            std::string tail = fdp.ConsumeRemainingBytesAsString();
            (void)phosphor::network::internal::isValidNtpServer(tail);
            (void)phosphor::network::internal::isHostnameValid(tail);
            fuzzStdplusParsers(tail);
            break;
        }
    }

    return 0;
}
