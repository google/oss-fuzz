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

// Fuzzes the PLDM Firmware Update package parser (DSP0267) in pldm
// (fw-update/package_parser.cpp) and its underlying libpldm decoders.
// Matches the production call flow in fw-update/update_manager.cpp and
// fw-update/item_update_manager.cpp.
//
// Because libpldm's decode_pldm_package_header_info validates the trailing
// IEEE CRC-32 checksum over the header before PackageParser::parse() runs,
// raw random mutations to header fields are almost always rejected at the
// checksum check. After testing the raw input as-is, if the input carries the
// PLDM v1 header UUID and a valid header-size field, we also recompute the
// header CRC-32 on a copy so mutations deeply exercise FD ID records,
// descriptors, vendor-defined descriptors, component image records, and size
// validation. Every crash found on the checksum-repaired buffer corresponds
// to a real crafted PLDM package with a valid CRC-32.

#include "fw-update/package_parser.hpp"

#include <libpldm/edac.h>
#include <libpldm/firmware_update.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace
{

constexpr std::array<uint8_t, PLDM_FWUP_UUID_LENGTH> kPldmFwupUuidV1{
    0xF0, 0x18, 0x87, 0x8C, 0xCB, 0x7D, 0x49, 0x43,
    0x98, 0x00, 0xA0, 0x2F, 0x05, 0x9A, 0xCA, 0x02};

void runPackageParser(std::vector<uint8_t>& fwPkgHdr)
{
    try
    {
        auto parser = pldm::fw_update::pkg::parsePkgHeader(fwPkgHdr);
        if (parser)
        {
            parser->parse(fwPkgHdr);
            const auto& records = parser->getFwDeviceIDRecords();
            const auto& compInfos = parser->getComponentImageInfos();
            volatile size_t sink = records.size() + compInfos.size();
            (void)sink;
        }
    }
    catch (...)
    {
        // Expected on invalid or malformed firmware packages.
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
    {
        return 0;
    }

    // Pass 1: Raw bytes as-is (exercises invalid UUID / bad CRC / truncation).
    std::vector<uint8_t> rawPkg(data, data + size);
    runPackageParser(rawPkg);

    // Pass 2: If the v1 UUID is present and pkgHeaderSize fits in the buffer,
    // repair the 4-byte little-endian header CRC-32 so mutations reach deep
    // parsing logic inside PackageParser::parse() and libpldm.
    if (size >= sizeof(pldm_package_header_information) &&
        std::equal(kPldmFwupUuidV1.begin(), kPldmFwupUuidV1.end(), data))
    {
        const uint16_t pkgHeaderSize =
            static_cast<uint16_t>(data[17]) |
            (static_cast<uint16_t>(data[18]) << 8);
        if (pkgHeaderSize >= sizeof(pldm_package_header_information) + 4 &&
            pkgHeaderSize <= size)
        {
            std::vector<uint8_t> fixedPkg(data, data + size);
            const size_t crcOffset = pkgHeaderSize - 4;
            const uint32_t crc = pldm_edac_crc32(fixedPkg.data(), crcOffset);
            fixedPkg[crcOffset] = static_cast<uint8_t>(crc & 0xFF);
            fixedPkg[crcOffset + 1] = static_cast<uint8_t>((crc >> 8) & 0xFF);
            fixedPkg[crcOffset + 2] = static_cast<uint8_t>((crc >> 16) & 0xFF);
            fixedPkg[crcOffset + 3] = static_cast<uint8_t>((crc >> 24) & 0xFF);
            runPackageParser(fixedPkg);
        }
    }

    return 0;
}
