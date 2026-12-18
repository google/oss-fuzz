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

#include "ncsi_util.hpp"

#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <netlink/msg.h>
#include <netlink/netlink.h>
#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <streambuf>
#include <string>
#include <vector>

namespace phosphor::network::ncsi
{
int fuzzNcsiSendCallback(struct nl_msg* msg, NCSIResponse& outResp);
int fuzzNcsiInfoCallback(struct nl_msg* msg, InterfaceInfo& outInfo);
void fuzzNcsiCmdHelpers(std::unique_ptr<Interface> iface,
                        std::optional<uint8_t> pkg,
                        std::optional<uint8_t> chan, bool verbose,
                        uint8_t subMode, uint32_t dumpHandle,
                        const std::string& dumpFile,
                        const std::string& mctpStr,
                        const std::vector<std::string>& args);
} // namespace phosphor::network::ncsi

namespace
{

namespace fs = std::filesystem;
using namespace phosphor::network::ncsi;

class NcsiNullBuf : public std::streambuf
{
  protected:
    int overflow(int c) override
    {
        return c;
    }
};

struct NcsiQuietStreams
{
    NcsiNullBuf buf;
    std::streambuf* oldCout;
    std::streambuf* oldCerr;

    NcsiQuietStreams() :
        oldCout(std::cout.rdbuf(&buf)), oldCerr(std::cerr.rdbuf(&buf))
    {}

    ~NcsiQuietStreams()
    {
        std::cout.rdbuf(oldCout);
        std::cerr.rdbuf(oldCerr);
    }
};

struct NcsiScratchFile
{
    std::string dumpPath;

    NcsiScratchFile()
    {
        std::error_code ec;
        fs::path root = "/tmp";
        if (fs::is_directory("/dev/shm", ec) &&
            ::access("/dev/shm", W_OK | X_OK) == 0)
        {
            root = "/dev/shm";
        }
        dumpPath =
            (root / ("pnd_ncsi_dump_" + std::to_string(::getpid()) + ".bin"))
                .string();
    }

    ~NcsiScratchFile()
    {
        std::error_code ec;
        fs::remove(dumpPath, ec);
    }
};

class MockNCSIInterface : public Interface
{
  public:
    explicit MockNCSIInterface(std::vector<std::vector<unsigned char>> resps) :
        responses(std::move(resps))
    {}

    std::optional<NCSIResponse> sendCommand(NCSICommand&) override
    {
        if (callCount >= 16 || callCount >= responses.size())
        {
            return std::nullopt;
        }
        NCSIResponse resp{};
        resp.full_payload = responses[callCount++];
        if (resp.parseFullPayload() != 0)
        {
            return std::nullopt;
        }
        return resp;
    }

    std::string toString() override
    {
        return "mock0";
    }

  private:
    std::vector<std::vector<unsigned char>> responses;
    size_t callCount = 0;
};

struct nl_msg* wrapGenlMsg(const uint8_t* payload, size_t len)
{
    // Build a valid nlmsghdr + genlmsghdr prefix followed by fuzzed netlink
    // attributes so genlmsg_parse() exercises attribute parsing deeply.
    const size_t total = NLMSG_HDRLEN + GENL_HDRLEN + len;
    std::vector<uint8_t> raw(total, 0);

    nlmsghdr nlh{};
    nlh.nlmsg_len = static_cast<uint32_t>(total);
    nlh.nlmsg_type = GENL_ID_CTRL;
    nlh.nlmsg_flags = 0;
    nlh.nlmsg_seq = 1;
    nlh.nlmsg_pid = 1;
    std::memcpy(raw.data(), &nlh, sizeof(nlh));

    genlmsghdr gh{};
    gh.cmd = 1;
    gh.version = 1;
    std::memcpy(raw.data() + NLMSG_HDRLEN, &gh, sizeof(gh));

    if (len > 0)
    {
        std::memcpy(raw.data() + NLMSG_HDRLEN + GENL_HDRLEN, payload, len);
    }

    return nlmsg_convert(reinterpret_cast<nlmsghdr*>(raw.data()));
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
    {
        return 0;
    }

    static const NcsiScratchFile scratch;
    NcsiQuietStreams quiet;

    const uint8_t mode = data[0] % 4;
    const uint8_t* body = data + 1;
    const size_t bodySize = size - 1;

    if (mode == 0)
    {
        // Mode 0: NCSIResponse::parseFullPayload + NCSICommand + NetlinkInterface
        NCSIResponse resp{};
        resp.full_payload.assign(body, body + bodySize);
        (void)resp.parseFullPayload();

        std::vector<unsigned char> payloadCopy(body, body + std::min(bodySize, size_t{256}));
        std::optional<uint8_t> ch =
            (bodySize > 0 && (body[0] & 1)) ? std::optional<uint8_t>(body[0] & 0x1f)
                                            : std::nullopt;
        NCSICommand cmd(body[0], body[0] >> 5, ch,
                        std::span<unsigned char>(payloadCopy));
        (void)cmd.getChannel();

        NetlinkInterface nlIf(1);
        (void)to_string(nlIf);
    }
    else if (mode == 1)
    {
        // Mode 1: generic netlink NCSI_CMD_SEND_CMD callback (sendCallBack)
        struct nl_msg* msg = wrapGenlMsg(body, std::min(bodySize, size_t{4096}));
        if (msg)
        {
            NCSIResponse outResp{};
            (void)fuzzNcsiSendCallback(msg, outResp);
            nlmsg_free(msg);
        }
    }
    else if (mode == 2)
    {
        // Mode 2: generic netlink NCSI_CMD_PKG_INFO callback (infoCallBack)
        struct nl_msg* msg = wrapGenlMsg(body, std::min(bodySize, size_t{4096}));
        if (msg)
        {
            InterfaceInfo outInfo{};
            (void)fuzzNcsiInfoCallback(msg, outInfo);
            nlmsg_free(msg);
        }
    }
    else
    {
        // Mode 3: ncsi-cmd parsers, ncsiDump, ncsiDiscover with mock Interface
        if (bodySize < 6)
        {
            return 0;
        }
        const uint8_t subMode = body[0];
        const bool verbose = (body[1] & 1) != 0;
        const bool hasPkg = (body[1] & 2) != 0;
        const bool hasChan = (body[1] & 4) != 0;
        const uint8_t handleSel = body[2] % 3;
        const uint32_t dumpHandle = (handleSel == 0)   ? 0xFFFF0000u
                                    : (handleSel == 1) ? 0xFFFF0001u
                                                       : 0x12345678u;
        const uint8_t pkgVal = body[3] & 0x07;
        const uint8_t chanVal = body[4] & 0x1f;
        const uint8_t numArgs = (body[5] % 5);

        const uint8_t* p = body + 6;
        size_t rem = bodySize - 6;

        auto takeStr = [&](size_t maxLen) -> std::string {
            size_t len = 0;
            while (len < rem && len < maxLen && p[len] != 0)
            {
                ++len;
            }
            std::string s(reinterpret_cast<const char*>(p), len);
            if (len < rem && p[len] == 0)
            {
                ++len;
            }
            p += len;
            rem -= len;
            return s;
        };

        std::string mctpStr = takeStr(32);
        std::vector<std::string> args;
        for (uint8_t i = 0; i < numArgs; ++i)
        {
            args.push_back(takeStr(64));
        }

        // Split remaining bytes into up to 4 mock NC-SI response chunks.
        std::vector<std::vector<unsigned char>> resps;
        while (rem > 0 && resps.size() < 4)
        {
            size_t chunkLen = std::min<size_t>(rem, p[0]);
            ++p;
            --rem;
            chunkLen = std::min(chunkLen, rem);
            resps.emplace_back(p, p + chunkLen);
            p += chunkLen;
            rem -= chunkLen;
        }

        auto mockIface = std::make_unique<MockNCSIInterface>(std::move(resps));
        std::optional<uint8_t> pkg =
            hasPkg ? std::optional<uint8_t>(pkgVal) : std::nullopt;
        std::optional<uint8_t> chan =
            hasChan ? std::optional<uint8_t>(chanVal) : std::nullopt;

        fuzzNcsiCmdHelpers(std::move(mockIface), pkg, chan, verbose, subMode,
                           dumpHandle, scratch.dumpPath, mctpStr, args);
    }

    return 0;
}
