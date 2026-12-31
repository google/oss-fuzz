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

// Fuzzes phosphor-host-ipmid's entity-map JSON parser
// (libipmid/entity_map_json.cpp::buildJsonEntityMap) and system info parameter
// store (sys_info_param.cpp::SysInfoParamStore). Both were previously 0%
// covered.

#include "sys_info_param.hpp"

#include <ipmid/entity_map_json.hpp>
#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
    {
        return 0;
    }

    uint8_t mode = data[0];
    data++;
    size--;

    if ((mode & 0x03) != 3)
    {
        // Fuzz libipmid/entity_map_json.cpp::buildJsonEntityMap()
        std::string input(reinterpret_cast<const char*>(data), size);
        auto parsed = nlohmann::json::parse(input, nullptr, false);
        if (!parsed.is_discarded())
        {
            auto entityMap = ipmi::sensor::buildJsonEntityMap(parsed);
            (void)entityMap.size();
        }
    }
    else
    {
        // Fuzz sys_info_param.cpp::SysInfoParamStore
        SysInfoParamStore store;
        size_t off = 0;
        while (off + 2 <= size)
        {
            uint8_t op = data[off++];
            uint8_t selector = data[off++];
            switch (op % 4)
            {
                case 0:
                {
                    size_t len = 0;
                    if (off < size)
                    {
                        uint8_t rawLen = data[off++];
                        len = std::min<size_t>(rawLen % 32, size - off);
                    }
                    std::string val(reinterpret_cast<const char*>(data + off),
                                    len);
                    off += len;
                    store.update(selector, val);
                    break;
                }
                case 1:
                {
                    auto [found, val] = store.lookup(selector);
                    (void)found;
                    (void)val;
                    break;
                }
                case 2:
                {
                    uint8_t enc = (off < size) ? data[off++] : 0;
                    store.updateEncoding(selector, enc);
                    break;
                }
                case 3:
                {
                    (void)store.lookupEncoding(selector);
                    break;
                }
            }
        }
    }

    return 0;
}
