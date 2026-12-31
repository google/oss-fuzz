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

// Fuzzes PLDM FRU Record Table parsing (DSP0257) in pldm
// (libpldmresponder/pdr_utils.cpp::parseFruRecordTable) and libpldm's
// decode_get_fru_record_table_resp, matching the untrusted MCTP response path
// in host-bmc/host_pdr_handler.cpp and pldmtool/pldm_fru_cmd.cpp.

#include "libpldmresponder/pdr_utils.hpp"

#include <libpldm/base.h>
#include <libpldm/fru.h>

#include <cstddef>
#include <cstdint>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
    {
        return 0;
    }

    // Path 1: Directly parse raw FRU record table bytes.
    auto directFrus =
        pldm::responder::pdr_utils::parseFruRecordTable(data, size);
    volatile size_t sink = directFrus.size();

    // Path 2: Exercise getEffecterDataSize on input byte.
    sink += pldm::responder::pdr_utils::getEffecterDataSize(data[0]);

    // Path 3: Decode a full PLDM GetFRURecordTable response message and pass
    // the extracted FRU table to parseFruRecordTable.
    if (size > sizeof(pldm_msg_hdr))
    {
        const size_t payloadLength = size - sizeof(pldm_msg_hdr);
        auto responsePtr = reinterpret_cast<const struct pldm_msg*>(data);
        uint8_t cc = 0;
        uint32_t nextDataTransferHandle = 0;
        uint8_t transferFlag = 0;
        size_t fruRecordTableLength = 0;
        std::vector<uint8_t> fruRecordTableData(payloadLength);

        auto rc = decode_get_fru_record_table_resp(
            responsePtr, payloadLength, &cc, &nextDataTransferHandle,
            &transferFlag, fruRecordTableData.data(), &fruRecordTableLength);
        if (rc == PLDM_SUCCESS && cc == PLDM_SUCCESS &&
            fruRecordTableLength <= fruRecordTableData.size())
        {
            auto decodedFrus = pldm::responder::pdr_utils::parseFruRecordTable(
                fruRecordTableData.data(), fruRecordTableLength);
            sink += decodedFrus.size();
        }
    }

    (void)sink;
    return 0;
}
