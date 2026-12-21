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

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

extern "C" {
#include "base.h"
#include "powersmoothing-powerprofile-api-v2.h"
}

#include "fuzzer_helpers.h"

namespace {
// Reusable 128 KiB scratch buffers for decoder output parameters (exceeds max
// uint16_t NSM payload length while keeping msg_buf heap-exact for ASan).
alignas(64) uint8_t g_scratch[16][131072];

void decode_featinfo_samples(const uint8_t* ptr, size_t rem,
                             uint16_t telemetry_count) {
    for (uint16_t i = 0; i < telemetry_count && rem > 0; ++i) {
        size_t consumed = 0;
        uint8_t tag = 0;
        bool valid = false;
        const uint8_t* sdata = nullptr;
        size_t slen = 0;
        int rc = decode_aggregate_resp_sample(
            reinterpret_cast<const struct nsm_aggregate_resp_sample*>(ptr), rem,
            &consumed, &tag, &valid, &sdata, &slen);
        if (rc != NSM_SW_SUCCESS || consumed == 0 || consumed > rem) {
            break;
        }
        uint16_t u16 = 0;
        uint32_t u32 = 0;
        switch (tag) {
            case FEATURE_FLAG_TAG:
                decodeFeatureFlagSample(sdata, slen, &u32);
                break;
            case CURRENT_TMP_SETTING_TAG:
                decodeCurrentTMPSettingSample(sdata, slen, &u32);
                break;
            case TMP_FLOOR_SETTING_TAG:
                decodeCurrentTMPFloorSettingSample(sdata, slen, &u32);
                break;
            case MAX_TMP_FLOOR_SETTING_TAG:
                decodeMaxTmpFloorSettingSample(sdata, slen, &u16);
                break;
            case MIN_TMP_FLOOR_SETTING_TAG:
                decodeMinTmpFloorSettingSample(sdata, slen, &u16);
                break;
            case FLOOR_WINDOW_MULTIPLIER_TAG:
                decodeFloorWindowMultiplierSample(sdata, slen, &u32);
                break;
            case MIN_PRIMARY_FLOOR_ACTIVATION_OFFSET_TAG:
                decodeMinPrimaryFloorActivationOffset(sdata, slen, &u32);
                break;
            case MIN_PRIMARY_FLOOR_ACTIVATION_POINT_TAG:
                decodeMinPrimaryFloorActivationPoint(sdata, slen, &u32);
                break;
            default:
                break;
        }
        ptr += consumed;
        rem -= consumed;
    }
}

void decode_profile_samples(const uint8_t* ptr, size_t rem,
                            uint16_t telemetry_count, bool is_current) {
    for (uint16_t i = 0; i < telemetry_count && rem > 0; ++i) {
        size_t consumed = 0;
        uint8_t tag = 0;
        bool valid = false;
        const uint8_t* sdata = nullptr;
        size_t slen = 0;
        int rc = decode_aggregate_resp_sample(
            reinterpret_cast<const struct nsm_aggregate_resp_sample*>(ptr), rem,
            &consumed, &tag, &valid, &sdata, &slen);
        if (rc != NSM_SW_SUCCESS || consumed == 0 || consumed > rem) {
            break;
        }
        uint8_t u8 = 0;
        uint16_t u16 = 0;
        uint32_t u32 = 0;
        if (is_current) {
            switch (tag) {
                case ACTIVE_PRESET_PROFILE_ID_TAG:
                    decodeActivePresetProfileSample(sdata, slen, &u8);
                    break;
                case ADMIN_OVERRIDE_MASK_TAG:
                    decodeAdminOverrideMaskSample(sdata, slen, &u16);
                    break;
                case CURRENT_TMP_FLOOR_SETTING_TAG:
                    decodeCurrentTMPFloorSample(sdata, slen, &u16);
                    break;
                case CURRENT_RAMPUP_RATE_TAG:
                    decodeCurrentRampupRateSample(sdata, slen, &u32);
                    break;
                case CURRENT_RAMPDOWN_RATE_TAG:
                    decodeCurrentRampdownRateSample(sdata, slen, &u32);
                    break;
                case CURRENT_RAMPDOWN_HYSTERESIS_TAG:
                    decodeCurrentRampdownHysteresisSample(sdata, slen, &u32);
                    break;
                case CURRENT_SECONDARY_FLOOR_TAG:
                    decodeCurrentSecondaryFloorSample(sdata, slen, &u32);
                    break;
                case CURRENT_PRIMARY_FLOOR_ACTIVATION_WINDOW_MULTIPLIER_TAG:
                    decodeCurrentPrimaryFloorActivationWindowMultiplierSample(
                        sdata, slen, &u8);
                    break;
                case CURRENT_PRIMARY_FLOOR_TARGET_WINDOW_TAG:
                    decodeCurrentPrimaryFloorTargetWindowSample(sdata, slen, &u8);
                    break;
                case CURRENT_PRIMARY_FLOOR_ACTIVATION_OFFSET_TAG:
                    decodeCurrentPrimaryFloorActivationOffsetSample(sdata, slen, &u32);
                    break;
                default:
                    break;
            }
        } else {
            switch (tag) {
                case PRESET_PROFILE_TMP_FLOOR_SETTING_TAG:
                    decodeCurrentTMPFloorSample(sdata, slen, &u16);
                    break;
                case PRESET_PROFILE_RAMPUP_RATE_TAG:
                    decodeCurrentRampupRateSample(sdata, slen, &u32);
                    break;
                case PRESET_PROFILE_RAMPDOWN_RATE_TAG:
                    decodeCurrentRampdownRateSample(sdata, slen, &u32);
                    break;
                case PRESET_PROFILE_RAMPDOWN_HYSTERESIS_TAG:
                    decodeCurrentRampdownHysteresisSample(sdata, slen, &u32);
                    break;
                case PRESET_PROFILE_SECONDARY_FLOOR_TAG:
                    decodeCurrentSecondaryFloorSample(sdata, slen, &u32);
                    break;
                case PRESET_PROFILE_PRIMARY_FLOOR_ACTIVATION_WINDOW_MULTIPLIER_TAG:
                    decodeCurrentPrimaryFloorActivationWindowMultiplierSample(
                        sdata, slen, &u8);
                    break;
                case PRESET_PROFILE_PRIMARY_FLOOR_TARGET_WINDOW_TAG:
                    decodeCurrentPrimaryFloorTargetWindowSample(sdata, slen, &u8);
                    break;
                case PRESET_PROFILE_PRIMARY_FLOOR_ACTIVATION_OFFSET_TAG:
                    decodeCurrentPrimaryFloorActivationOffsetSample(sdata, slen, &u32);
                    break;
                default:
                    break;
            }
        }
        ptr += consumed;
        rem -= consumed;
    }
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) {
        return 0;
    }

    switch (data[0] % 28) {
        case 0: {  // decode_get_powersmoothing_featinfo_v2_req
            if (size < 1 + sizeof(struct nsm_msg_hdr)) return 0;
            std::vector<uint8_t> msg_buf(data + 1, data + size);
            if (!validate_nsm_msg_length(msg_buf.data(), msg_buf.size())) return 0;
            const auto* msg = reinterpret_cast<const struct nsm_msg*>(msg_buf.data());
            decode_get_powersmoothing_featinfo_v2_req(msg, msg_buf.size());
            break;
        }
        case 1: {  // decode_get_powersmoothing_featinfo_v2_resp + aggregate samples
            if (size < 1 + sizeof(struct nsm_msg_hdr)) return 0;
            std::vector<uint8_t> msg_buf(data + 1, data + size);
            if (!validate_nsm_msg_length(msg_buf.data(), msg_buf.size())) return 0;
            const auto* msg = reinterpret_cast<const struct nsm_msg*>(msg_buf.data());
            memset(g_scratch[0], 0, 256);
            auto* out_0 = reinterpret_cast<size_t*>(g_scratch[0]);
            memset(g_scratch[1], 0, 256);
            auto* out_1 = reinterpret_cast<uint8_t*>(g_scratch[1]);
            memset(g_scratch[2], 0, 256);
            auto* out_2 = reinterpret_cast<uint16_t*>(g_scratch[2]);
            if (decode_get_powersmoothing_featinfo_v2_resp(
                    msg, msg_buf.size(), out_0, out_1, out_2) == NSM_SW_SUCCESS &&
                *out_1 == NSM_SUCCESS && *out_0 <= msg_buf.size()) {
                decode_featinfo_samples(msg_buf.data() + *out_0,
                                        msg_buf.size() - *out_0, *out_2);
            }
            break;
        }
        case 2: {  // decode_get_current_profile_info_v2_req
            if (size < 1 + sizeof(struct nsm_msg_hdr)) return 0;
            std::vector<uint8_t> msg_buf(data + 1, data + size);
            if (!validate_nsm_msg_length(msg_buf.data(), msg_buf.size())) return 0;
            const auto* msg = reinterpret_cast<const struct nsm_msg*>(msg_buf.data());
            decode_get_current_profile_info_v2_req(msg, msg_buf.size());
            break;
        }
        case 3: {  // decode_get_current_profile_info_v2_resp + aggregate samples
            if (size < 1 + sizeof(struct nsm_msg_hdr)) return 0;
            std::vector<uint8_t> msg_buf(data + 1, data + size);
            if (!validate_nsm_msg_length(msg_buf.data(), msg_buf.size())) return 0;
            const auto* msg = reinterpret_cast<const struct nsm_msg*>(msg_buf.data());
            memset(g_scratch[0], 0, 256);
            auto* out_0 = reinterpret_cast<size_t*>(g_scratch[0]);
            memset(g_scratch[1], 0, 256);
            auto* out_1 = reinterpret_cast<uint8_t*>(g_scratch[1]);
            memset(g_scratch[2], 0, 256);
            auto* out_2 = reinterpret_cast<uint16_t*>(g_scratch[2]);
            if (decode_get_current_profile_info_v2_resp(
                    msg, msg_buf.size(), out_0, out_1, out_2) == NSM_SW_SUCCESS &&
                *out_1 == NSM_SUCCESS && *out_0 <= msg_buf.size()) {
                decode_profile_samples(msg_buf.data() + *out_0,
                                       msg_buf.size() - *out_0, *out_2, true);
            }
            break;
        }
        case 4: {  // decode_get_preset_profile_info_v2_req
            if (size < 1 + sizeof(struct nsm_msg_hdr)) return 0;
            std::vector<uint8_t> msg_buf(data + 1, data + size);
            if (!validate_nsm_msg_length(msg_buf.data(), msg_buf.size())) return 0;
            const auto* msg = reinterpret_cast<const struct nsm_msg*>(msg_buf.data());
            decode_get_preset_profile_info_v2_req(msg, msg_buf.size());
            break;
        }
        case 5: {  // decode_get_preset_profile_info_v2_resp + aggregate samples
            if (size < 1 + sizeof(struct nsm_msg_hdr)) return 0;
            std::vector<uint8_t> msg_buf(data + 1, data + size);
            if (!validate_nsm_msg_length(msg_buf.data(), msg_buf.size())) return 0;
            const auto* msg = reinterpret_cast<const struct nsm_msg*>(msg_buf.data());
            memset(g_scratch[0], 0, 256);
            auto* out_0 = reinterpret_cast<size_t*>(g_scratch[0]);
            memset(g_scratch[1], 0, 256);
            auto* out_1 = reinterpret_cast<uint8_t*>(g_scratch[1]);
            memset(g_scratch[2], 0, 256);
            auto* out_2 = reinterpret_cast<uint16_t*>(g_scratch[2]);
            if (decode_get_preset_profile_info_v2_resp(
                    msg, msg_buf.size(), out_0, out_1, out_2) == NSM_SW_SUCCESS &&
                *out_1 == NSM_SUCCESS && *out_0 <= msg_buf.size()) {
                decode_profile_samples(msg_buf.data() + *out_0,
                                       msg_buf.size() - *out_0, *out_2, false);
            }
            break;
        }
        case 6: {  // decode_get_admin_override_profile_info_v2_req
            if (size < 1 + sizeof(struct nsm_msg_hdr)) return 0;
            std::vector<uint8_t> msg_buf(data + 1, data + size);
            if (!validate_nsm_msg_length(msg_buf.data(), msg_buf.size())) return 0;
            const auto* msg = reinterpret_cast<const struct nsm_msg*>(msg_buf.data());
            decode_get_admin_override_profile_info_v2_req(msg, msg_buf.size());
            break;
        }
        case 7: {  // decode_get_admin_override_profile_info_v2_resp + aggregate samples
            if (size < 1 + sizeof(struct nsm_msg_hdr)) return 0;
            std::vector<uint8_t> msg_buf(data + 1, data + size);
            if (!validate_nsm_msg_length(msg_buf.data(), msg_buf.size())) return 0;
            const auto* msg = reinterpret_cast<const struct nsm_msg*>(msg_buf.data());
            memset(g_scratch[0], 0, 256);
            auto* out_0 = reinterpret_cast<size_t*>(g_scratch[0]);
            memset(g_scratch[1], 0, 256);
            auto* out_1 = reinterpret_cast<uint8_t*>(g_scratch[1]);
            memset(g_scratch[2], 0, 256);
            auto* out_2 = reinterpret_cast<uint16_t*>(g_scratch[2]);
            if (decode_get_admin_override_profile_info_v2_resp(
                    msg, msg_buf.size(), out_0, out_1, out_2) == NSM_SW_SUCCESS &&
                *out_1 == NSM_SUCCESS && *out_0 <= msg_buf.size()) {
                decode_profile_samples(msg_buf.data() + *out_0,
                                       msg_buf.size() - *out_0, *out_2, false);
            }
            break;
        }
        case 8: {  // decode4ByteOfUint32Sample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint32_t out = 0;
            decode4ByteOfUint32Sample(buf.data(), buf.size(), &out);
            break;
        }
        case 9: {  // decode2ByteOfUint16Sample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint16_t out = 0;
            decode2ByteOfUint16Sample(buf.data(), buf.size(), &out);
            break;
        }
        case 10: {  // decodeFeatureFlagSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint32_t out = 0;
            decodeFeatureFlagSample(buf.data(), buf.size(), &out);
            break;
        }
        case 11: {  // decodeCurrentTMPSettingSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint32_t out = 0;
            decodeCurrentTMPSettingSample(buf.data(), buf.size(), &out);
            break;
        }
        case 12: {  // decodeCurrentTMPFloorSettingSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint32_t out = 0;
            decodeCurrentTMPFloorSettingSample(buf.data(), buf.size(), &out);
            break;
        }
        case 13: {  // decodeMaxTmpFloorSettingSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint16_t out = 0;
            decodeMaxTmpFloorSettingSample(buf.data(), buf.size(), &out);
            break;
        }
        case 14: {  // decodeMinTmpFloorSettingSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint16_t out = 0;
            decodeMinTmpFloorSettingSample(buf.data(), buf.size(), &out);
            break;
        }
        case 15: {  // decodeFloorWindowMultiplierSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint32_t out = 0;
            decodeFloorWindowMultiplierSample(buf.data(), buf.size(), &out);
            break;
        }
        case 16: {  // decodeMinPrimaryFloorActivationOffset
            std::vector<uint8_t> buf(data + 1, data + size);
            uint32_t out = 0;
            decodeMinPrimaryFloorActivationOffset(buf.data(), buf.size(), &out);
            break;
        }
        case 17: {  // decodeMinPrimaryFloorActivationPoint
            std::vector<uint8_t> buf(data + 1, data + size);
            uint32_t out = 0;
            decodeMinPrimaryFloorActivationPoint(buf.data(), buf.size(), &out);
            break;
        }
        case 18: {  // decodeActivePresetProfileSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint8_t out = 0;
            decodeActivePresetProfileSample(buf.data(), buf.size(), &out);
            break;
        }
        case 19: {  // decodeAdminOverrideMaskSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint16_t out = 0;
            decodeAdminOverrideMaskSample(buf.data(), buf.size(), &out);
            break;
        }
        case 20: {  // decodeCurrentTMPFloorSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint16_t out = 0;
            decodeCurrentTMPFloorSample(buf.data(), buf.size(), &out);
            break;
        }
        case 21: {  // decodeCurrentRampupRateSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint32_t out = 0;
            decodeCurrentRampupRateSample(buf.data(), buf.size(), &out);
            break;
        }
        case 22: {  // decodeCurrentRampdownRateSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint32_t out = 0;
            decodeCurrentRampdownRateSample(buf.data(), buf.size(), &out);
            break;
        }
        case 23: {  // decodeCurrentRampdownHysteresisSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint32_t out = 0;
            decodeCurrentRampdownHysteresisSample(buf.data(), buf.size(), &out);
            break;
        }
        case 24: {  // decodeCurrentSecondaryFloorSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint32_t out = 0;
            decodeCurrentSecondaryFloorSample(buf.data(), buf.size(), &out);
            break;
        }
        case 25: {  // decodeCurrentPrimaryFloorActivationWindowMultiplierSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint8_t out = 0;
            decodeCurrentPrimaryFloorActivationWindowMultiplierSample(
                buf.data(), buf.size(), &out);
            break;
        }
        case 26: {  // decodeCurrentPrimaryFloorTargetWindowSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint8_t out = 0;
            decodeCurrentPrimaryFloorTargetWindowSample(buf.data(), buf.size(), &out);
            break;
        }
        case 27: {  // decodeCurrentPrimaryFloorActivationOffsetSample
            std::vector<uint8_t> buf(data + 1, data + size);
            uint32_t out = 0;
            decodeCurrentPrimaryFloorActivationOffsetSample(
                buf.data(), buf.size(), &out);
            break;
        }
    }

    return 0;
}
