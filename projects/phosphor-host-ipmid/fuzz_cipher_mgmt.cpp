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

// Fuzzes phosphor-host-ipmid's RMCP+ cipher suite privilege management
// (user_channel/cipher_mgmt.cpp::CipherConfig):
//   - Loading & merging default and override privilege configs
//     (loadCSPrivilegesToMap, readCSPrivilegeLevels, updateCSPrivilegesMap)
//   - Privilege string <-> uint4_t index conversions
//   - Untrusted IPMI channel/privilege operations via getCSPrivilegeLevels()
//     and setCSPrivilegeLevels() with atomic override file rewrites and reloads
//
// Rationale: CipherConfig manages security-critical RMCP+ cipher suite
// privilege levels per IPMI channel and handles untrusted IPMI Set/Get LAN
// configuration parameters. Previously 0% covered.

#include "user_channel/cipher_mgmt.hpp"

#include <nlohmann/json.hpp>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <fstream>
#include <string>

namespace ipmi
{

// Minimal definitions required by user_channel/cipher_mgmt.cpp without pulling
// in the D-Bus-coupled ChannelConfig singleton.
const std::array<std::string, PRIVILEGE_OEM + 1> privList = {
    "priv-reserved", "priv-callback", "priv-user",
    "priv-operator", "priv-admin",    "priv-oem"};

bool isValidChannel(const uint8_t chNum)
{
    return chNum < maxIpmiChannels;
}

} // namespace ipmi

namespace
{

std::string g_scratchDir;
std::string g_defaultFile;
std::string g_overrideFile;

void cleanupScratchDir()
{
    if (!g_scratchDir.empty())
    {
        unlink(g_defaultFile.c_str());
        unlink(g_overrideFile.c_str());
        rmdir(g_scratchDir.c_str());
    }
}

bool ensureScratchDir()
{
    if (!g_scratchDir.empty())
    {
        return true;
    }
    char tmpl[] = "/dev/shm/ipmid_cipher_fuzz_XXXXXX";
    if (mkdtemp(tmpl) != nullptr)
    {
        g_scratchDir = tmpl;
    }
    else
    {
        char fallback[] = "/tmp/ipmid_cipher_fuzz_XXXXXX";
        if (mkdtemp(fallback) == nullptr)
        {
            return false;
        }
        g_scratchDir = fallback;
    }
    g_defaultFile = g_scratchDir + "/default_cs_priv.json";
    g_overrideFile = g_scratchDir + "/override_cs_priv.json";
    std::atexit(cleanupScratchDir);
    return true;
}

void writeStringFile(const std::string& path, const std::string& content)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (out.is_open())
    {
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
    }
}

// Build a schema-valid cs_privilege_levels.json from fuzzer-selected channel
// mask and privilege strings (including invalid strings to exercise
// convertToPrivLimitIndex error handling).
std::string buildSchemaJson(uint16_t channelMask, const uint8_t*& p,
                            size_t& rem)
{
    nlohmann::json root = nlohmann::json::object();
    for (uint8_t ch = 0; ch < ipmi::maxIpmiChannels; ++ch)
    {
        if ((channelMask & (1u << ch)) == 0)
        {
            continue;
        }
        nlohmann::json chObj = nlohmann::json::object();
        for (uint8_t cs = 0; cs < ipmi::maxCSRecords; ++cs)
        {
            std::string privStr;
            if (rem > 0)
            {
                uint8_t sel = *p++;
                --rem;
                if (sel < ipmi::privList.size())
                {
                    privStr = ipmi::privList[sel];
                }
                else if (sel == 0xFF && rem > 0)
                {
                    uint8_t rawLen = *p++;
                    --rem;
                    size_t slen = std::min<size_t>(rawLen % 24, rem);
                    privStr.assign(reinterpret_cast<const char*>(p), slen);
                    p += slen;
                    rem -= slen;
                }
                else
                {
                    privStr = ipmi::privList[sel % ipmi::privList.size()];
                }
            }
            else
            {
                privStr = "priv-admin";
            }
            chObj["CipherID" + std::to_string(cs)] = std::move(privStr);
        }
        root["Channel" + std::to_string(ch)] = std::move(chObj);
    }
    return root.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 6 || !ensureScratchDir())
    {
        return 0;
    }

    const uint8_t* p = data;
    size_t rem = size;

    uint8_t flags = *p++;
    uint8_t chMaskLo = *p++;
    uint8_t chMaskHi = *p++;
    --rem;
    rem -= 2;

    uint16_t defaultMask =
        static_cast<uint16_t>(chMaskLo) | (static_cast<uint16_t>(chMaskHi) << 8);
    // Keep at most 4 channels per iteration for high throughput.
    defaultMask &= 0x000Fu;

    uint8_t mode = flags & 0x03;
    if (mode == 0)
    {
        // Missing default config file path.
        unlink(g_defaultFile.c_str());
        unlink(g_overrideFile.c_str());
    }
    else if (mode == 1)
    {
        // Null/empty JSON default file (tests readCSPrivilegeLevels nullptr).
        writeStringFile(g_defaultFile, (flags & 0x04) ? "null" : "{}");
        if (flags & 0x08)
        {
            writeStringFile(g_overrideFile, "null");
        }
        else
        {
            unlink(g_overrideFile.c_str());
        }
    }
    else
    {
        // Schema-valid default file with fuzzer-controlled channel privilege
        // values and optional override file.
        writeStringFile(g_defaultFile, buildSchemaJson(defaultMask, p, rem));
        if (flags & 0x08)
        {
            uint16_t ovrMask = static_cast<uint16_t>((flags >> 4) & 0x0Fu);
            writeStringFile(g_overrideFile, buildSchemaJson(ovrMask, p, rem));
        }
        else
        {
            unlink(g_overrideFile.c_str());
        }
    }

    try
    {
        ipmi::CipherConfig cfg(g_overrideFile, g_defaultFile);

        // Execute a fuzzer-driven sequence of IPMI Get/Set CS privilege calls.
        int ops = 0;
        while (rem >= 2 && ops < 6)
        {
            ++ops;
            uint8_t op = *p++;
            uint8_t chNum = *p++;
            rem -= 2;

            if ((op & 0x01) == 0)
            {
                std::array<uint4_t, ipmi::maxCSRecords> outPrivs{};
                (void)cfg.getCSPrivilegeLevels(chNum, outPrivs);
            }
            else
            {
                std::array<uint4_t, ipmi::maxCSRecords> reqPrivs{};
                for (size_t i = 0; i < ipmi::maxCSRecords && rem > 0; ++i)
                {
                    reqPrivs[i] = static_cast<uint4_t>((*p++) & 0x0F);
                    --rem;
                }
                (void)cfg.setCSPrivilegeLevels(chNum, reqPrivs);
            }
        }

        // Reload from disk to exercise persisted override merging.
        if (flags & 0x10)
        {
            ipmi::CipherConfig reloaded(g_overrideFile, g_defaultFile);
            std::array<uint4_t, ipmi::maxCSRecords> outPrivs{};
            (void)reloaded.getCSPrivilegeLevels(chMaskLo & 0x0F, outPrivs);
        }
    }
    catch (const std::exception&)
    {
        // Expected nlohmann::json exceptions on malformed configs.
    }

    unlink(g_defaultFile.c_str());
    unlink(g_overrideFile.c_str());
    return 0;
}
