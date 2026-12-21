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

#include "netlink.hpp"
#include "rtnetlink.hpp"
#include "types.hpp"

#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace
{

struct DgramPair
{
    int fds[2] = {-1, -1};

    DgramPair()
    {
        if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0,
                         fds) != 0)
        {
            fds[0] = fds[1] = -1;
        }
    }

    ~DgramPair()
    {
        if (fds[0] >= 0)
        {
            ::close(fds[0]);
        }
        if (fds[1] >= 0)
        {
            ::close(fds[1]);
        }
    }

    void drain() const
    {
        if (fds[0] < 0)
        {
            return;
        }
        char discard[64];
        while (::recv(fds[0], discard, sizeof(discard), MSG_DONTWAIT) > 0)
        {}
    }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0)
    {
        return 0;
    }

    std::string_view input(reinterpret_cast<const char*>(data), size);

    // 1. Test intfFromRtm
    try
    {
        auto info = phosphor::network::netlink::intfFromRtm(input);
        (void)(info == info);
    }
    catch (...)
    {}

    // 2. Test addrFromRtm
    try
    {
        auto addr = phosphor::network::netlink::addrFromRtm(input);
        (void)(addr == addr);
    }
    catch (...)
    {}

    // 3. Test neighFromRtm
    try
    {
        auto neigh = phosphor::network::netlink::neighFromRtm(input);
        (void)(neigh == neigh);
    }
    catch (...)
    {}

    // 4. Test gatewayFromRtm
    try
    {
        (void)phosphor::network::netlink::gatewayFromRtm(input);
    }
    catch (...)
    {}

    // 5. Test extractRtAttr in a loop
    {
        std::string_view attrInput = input;
        while (!attrInput.empty())
        {
            try
            {
                auto [hdr, attrData] =
                    phosphor::network::netlink::extractRtAttr(attrInput);
                (void)hdr;
                (void)attrData;
            }
            catch (...)
            {
                break;
            }
        }
    }

    // 6. Test detail::processMsg (including multi-message stream loop)
    {
        std::string_view msgInput = input;
        bool done = true;
        auto cb = [](const nlmsghdr& hdr, std::string_view payload) {
            try
            {
                switch (hdr.nlmsg_type)
                {
                    case RTM_NEWLINK:
                    case RTM_DELLINK:
                        (void)phosphor::network::netlink::intfFromRtm(payload);
                        break;
                    case RTM_NEWADDR:
                    case RTM_DELADDR:
                        (void)phosphor::network::netlink::addrFromRtm(payload);
                        break;
                    case RTM_NEWNEIGH:
                    case RTM_DELNEIGH:
                        (void)phosphor::network::netlink::neighFromRtm(payload);
                        break;
                    case RTM_NEWROUTE:
                    case RTM_DELROUTE:
                        (void)phosphor::network::netlink::gatewayFromRtm(
                            payload);
                        break;
                }
            }
            catch (...)
            {}
        };
        try
        {
            do
            {
                phosphor::network::netlink::detail::processMsg(msgInput, done,
                                                               cb);
            } while (!done && !msgInput.empty());
        }
        catch (...)
        {}
    }

    // 7. Test netlink::receive() via a non-blocking SOCK_DGRAM socketpair
    static const DgramPair sockPair;
    if (sockPair.fds[0] >= 0 && sockPair.fds[1] >= 0)
    {
        const size_t sendLen = std::min(size, static_cast<size_t>(8192));
        if (::send(sockPair.fds[1], data, sendLen, MSG_DONTWAIT) ==
            static_cast<ssize_t>(sendLen))
        {
            auto cb = [](const nlmsghdr&, std::string_view) {};
            try
            {
                (void)phosphor::network::netlink::receive(sockPair.fds[0], cb);
            }
            catch (...)
            {}
            sockPair.drain();
        }
    }

    return 0;
}
