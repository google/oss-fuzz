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

#include <cstddef>
#include <cstdint>
#include <string>

#include <fuzzer/FuzzedDataProvider.h>

#include "absl/time/time.h"
#include "action_validation.h"
#include "fuzz_common.h"
#include "safepower_agent.pb.h"
#include "safepower_agent_config.pb.h"
#include "system_state.pb.h"

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) {
  safepower_agent::fuzz::SilenceAbseilLogs();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  auto& ctx = safepower_agent::fuzz::GetFuzzDaemonContext();
  ctx.ResetForIteration(absl::FromUnixSeconds(1234567890));

  if (size < 4) return 0;
  FuzzedDataProvider provider(data, size);

  uint8_t flags = provider.ConsumeIntegral<uint8_t>();
  int32_t max_boots = 10;
  switch (flags & 0x03) {
    case 0:
      max_boots = provider.ConsumeIntegralInRange<int32_t>(1, 16);
      break;
    case 1:
      max_boots = 0;
      break;
    case 2:
      max_boots = -1;
      break;
    case 3:
      max_boots = safepower_agent::kMaxBootCount + 1;
      break;
  }
  int32_t max_timeout_sec =
      provider.ConsumeIntegralInRange<int32_t>(0, 86400);

  size_t remaining = provider.remaining_bytes();
  if (remaining < 2) return 0;
  size_t req_size = provider.ConsumeIntegralInRange<size_t>(0, remaining);
  std::string req_bytes = provider.ConsumeBytesAsString(req_size);
  std::string state_bytes = provider.ConsumeRemainingBytesAsString();

  safepower_agent_proto::StartActionRequest request;
  if (!request.ParseFromString(req_bytes)) {
    return 0;
  }

  safepower_agent_proto::SystemState initial_system_state;
  if (!initial_system_state.ParseFromString(state_bytes)) {
    return 0;
  }

  absl::Time start_time = absl::FromUnixSeconds(1234567890);
  safepower_agent_config::ConditionValidationOptions options;
  options.set_max_boots(max_boots);
  options.set_max_timeout_seconds(max_timeout_sec);

  std::string node_entity_tag = "node-1";
  if ((flags & 0x04) == 0 && !initial_system_state.node_state().empty()) {
    node_entity_tag = initial_system_state.node_state().begin()->first;
  } else if ((flags & 0x08) != 0) {
    node_entity_tag.clear();
  }

  (void)safepower_agent::ValidateRequest(
      request, node_entity_tag, initial_system_state, start_time, options);
  return 0;
}
