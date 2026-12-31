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

#include "absl/strings/string_view.h"
#include "absl/time/time.h"
#include "action.pb.h"
#include "action_validation.h"
#include "condition.h"
#include "daemon_context.h"
#include "fuzz_common.h"
#include "parse_text_proto.h"
#include "safepower_agent_config.pb.h"
#include "state_merge.h"
#include "state_persistence.pb.h"
#include "system_state.pb.h"

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) {
  safepower_agent::fuzz::SilenceAbseilLogs();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;

  uint8_t selector = data[0];
  absl::string_view text(reinterpret_cast<const char*>(data + 1), size - 1);

  switch (selector % 5) {
    case 0: {
      auto cfg = safepower_agent::ParseTextProto<
          safepower_agent_config::SafePowerAgentConfig>(text);
      if (cfg.ok()) {
        (void)safepower_agent::GetMaxSystemStateBytes(*cfg);
      }
      break;
    }
    case 1: {
      auto req = safepower_agent::ParseTextProto<
          safepower_agent_proto::StartActionRequest>(text);
      if (req.ok()) {
        safepower_agent_proto::SystemState state;
        (*state.mutable_node_state())["node-1"]
            .mutable_boot_state()
            ->set_boot_counter(1);
        safepower_agent_config::ConditionValidationOptions opts;
        opts.set_max_boots(5);
        opts.set_max_timeout_seconds(3600);
        (void)safepower_agent::ValidateRequest(
            *req, "node-1", state, absl::FromUnixSeconds(1719657600), opts);
      }
      break;
    }
    case 2: {
      auto st = safepower_agent::ParseTextProto<
          safepower_agent_proto::SystemState>(text);
      if (st.ok()) {
        safepower_agent_proto::SystemState base;
        (void)safepower_agent::CheckStateUpdateSize(base, *st, 1024);
        safepower_agent::ApplyStateUpdate(base, *st);
      }
      break;
    }
    case 3: {
      auto cond = safepower_agent::ParseTextProto<
          safepower_agent_proto::Condition>(text);
      if (cond.ok()) {
        safepower_agent_proto::SystemState state;
        (*state.mutable_node_state())["node-1"]
            .mutable_boot_state()
            ->set_boot_counter(2);
        const absl::Time t0 = absl::FromUnixSeconds(1719657600);
        (void)safepower_agent::Condition::Matches(
            *cond, state, t0, t0 + absl::Seconds(60));
      }
      break;
    }
    case 4: {
      (void)safepower_agent::ParseTextProto<
          safepower_agent_persistence_proto::SavedActions>(text);
      break;
    }
  }

  return 0;
}
