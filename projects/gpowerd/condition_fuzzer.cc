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
#include <memory>
#include <sstream>
#include <string>

#include <fuzzer/FuzzedDataProvider.h>

#include "absl/status/status.h"
#include "absl/time/time.h"
#include "action.pb.h"
#include "condition.h"
#include "fuzz_common.h"
#include "state_merge.h"
#include "state_updater.h"
#include "system_state.pb.h"

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) {
  safepower_agent::fuzz::SilenceAbseilLogs();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6) return 0;

  FuzzedDataProvider provider(data, size);

  // Consume scalar parameters BEFORE consuming remaining proto bytes.
  int64_t time_offset_sec =
      provider.ConsumeIntegralInRange<int64_t>(-3600, 3600 * 24);
  size_t max_state_bytes =
      provider.ConsumeIntegralInRange<size_t>(0, 4096);
  bool run_stateful = provider.ConsumeBool();
  bool final_update = provider.ConsumeBool();

  size_t rem = provider.remaining_bytes();
  if (rem < 2) return 0;
  size_t cond_len = provider.ConsumeIntegralInRange<size_t>(0, rem);
  std::string cond_bytes = provider.ConsumeBytesAsString(cond_len);

  rem = provider.remaining_bytes();
  size_t state1_len = provider.ConsumeIntegralInRange<size_t>(0, rem);
  std::string state1_bytes = provider.ConsumeBytesAsString(state1_len);
  std::string state2_bytes = provider.ConsumeRemainingBytesAsString();

  safepower_agent_proto::Condition condition_proto;
  if (!condition_proto.ParseFromString(cond_bytes)) {
    return 0;
  }

  safepower_agent_proto::SystemState state1;
  if (!state1.ParseFromString(state1_bytes)) {
    return 0;
  }

  safepower_agent_proto::SystemState state2;
  if (!state2.ParseFromString(state2_bytes)) {
    state2.Clear();
  }

  const absl::Time start_time = absl::FromUnixSeconds(1719657600);
  const absl::Time current_time = start_time + absl::Seconds(time_offset_sec);

  // 1. Stateless Condition::Matches across initial and merged states.
  (void)safepower_agent::Condition::Matches(
      condition_proto, state1, start_time, current_time);
  safepower_agent_proto::SystemState merged =
      safepower_agent::MergeState(state1, state2);
  (void)safepower_agent::Condition::Matches(
      condition_proto, merged, start_time, current_time);

  // 2. Stateful Condition::WaitForMatch + StateUpdater + StateForwarder.
  if (run_stateful) {
    auto& ctx = safepower_agent::fuzz::GetFuzzDaemonContext();
    ctx.ResetForIteration(start_time);

    auto local_updater = std::make_shared<
        safepower_agent::StateUpdater<safepower_agent_proto::SystemState>>(
        state1, /*final_state=*/false, max_state_bytes, "local");
    auto global_updater = std::make_shared<
        safepower_agent::StateUpdater<safepower_agent_proto::SystemState>>(
        safepower_agent_proto::SystemState{}, /*final_state=*/false,
        max_state_bytes, "global");
    safepower_agent::StateForwarder<safepower_agent_proto::SystemState>
        forwarder(local_updater, global_updater);

    auto idle_h = local_updater->OnIdle([] {});
    auto active_h = local_updater->OnActive([] {});

    safepower_agent::Condition cond(condition_proto, start_time);
    bool callback_ran = false;
    absl::Status wait_status = cond.WaitForMatch(
        "fuzz.cond", global_updater,
        [&callback_ran](absl::Status /*st*/,
                        safepower_agent::Condition::MatchList /*matches*/) {
          callback_ran = true;
        });

    if (wait_status.ok()) {
      (void)local_updater->TryUpdateState(state2, final_update);
      ctx.set_now(current_time);
      ctx.fuzz_scheduler().Drain(16);
      std::ostringstream oss;
      cond.DumpDebugInfo(oss);
    }

    // Cancel pending callbacks before destroying Condition/StateUpdater.
    ctx.fuzz_scheduler().CancelAll().IgnoreError();
  }

  return 0;
}
