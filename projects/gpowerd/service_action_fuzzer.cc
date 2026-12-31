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
#include <utility>

#include <fuzzer/FuzzedDataProvider.h>

#include "absl/functional/any_invocable.h"
#include "absl/status/status.h"
#include "absl/time/time.h"
#include "action.pb.h"
#include "action_context.h"
#include "daemon_context.h"
#include "fuzz_common.h"
#include "safepower_agent.pb.h"
#include "safepower_agent_config.pb.h"
#include "service_impl.h"
#include "state_persistence.pb.h"
#include "state_updater.h"
#include "system_state.pb.h"

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) {
  safepower_agent::fuzz::SilenceAbseilLogs();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;

  FuzzedDataProvider provider(data, size);

  uint8_t flags = provider.ConsumeIntegral<uint8_t>();
  int32_t max_state_bytes_cfg =
      provider.ConsumeIntegralInRange<int32_t>(-1, 4096);
  int64_t advance_sec =
      provider.ConsumeIntegralInRange<int64_t>(0, 7200);
  bool action_succeeds = (flags & 0x01) != 0;
  bool action_disruptive = (flags & 0x02) != 0;
  bool test_disruption = (flags & 0x04) != 0;
  bool fail_storage_write = (flags & 0x08) != 0;
  bool read_only_mode = (flags & 0x10) != 0;
  bool load_saved = (flags & 0x20) != 0;

  std::string start_req_bytes = provider.ConsumeRandomLengthString(512);
  std::string state1_bytes = provider.ConsumeRandomLengthString(512);
  std::string state2_bytes = provider.ConsumeRandomLengthString(512);
  std::string saved_bytes = provider.ConsumeRemainingBytesAsString();

  safepower_agent_proto::StartActionRequest start_req;
  if (!start_req.ParseFromString(start_req_bytes)) {
    return 0;
  }

  safepower_agent_proto::SystemState state1;
  if (!state1.ParseFromString(state1_bytes)) {
    state1.Clear();
  }

  safepower_agent_proto::SystemState state2;
  if (!state2.ParseFromString(state2_bytes)) {
    state2.Clear();
  }

  safepower_agent_persistence_proto::SavedActions saved_actions;
  if (load_saved && !saved_actions.ParseFromString(saved_bytes)) {
    saved_actions.Clear();
  }
  if (saved_actions.saved_action_records_size() > 4) {
    saved_actions.mutable_saved_action_records()->DeleteSubrange(
        4, saved_actions.saved_action_records_size() - 4);
  }

  const absl::Time base_time = absl::FromUnixSeconds(1719657600);
  auto& ctx = safepower_agent::fuzz::GetFuzzDaemonContext();
  std::string entity_tag = "node-1";
  if (!state1.node_state().empty()) {
    entity_tag = state1.node_state().begin()->first;
  }
  ctx.ResetForIteration(base_time, entity_tag);
  ctx.fuzz_storage().Reset(saved_actions, /*fail_read=*/false,
                           fail_storage_write);
  ctx.set_return_unimplemented_build_info((flags & 0x40) != 0);

  safepower_agent_config::SafePowerAgentConfig config = ctx.config();
  config.set_max_system_state_bytes(max_state_bytes_cfg);
  ctx.set_config(config);

  size_t max_state_bytes = safepower_agent::GetMaxSystemStateBytes(config);
  safepower_agent::LogCondensedNodeEntities(ctx.offline_node_entities());

  auto local_updater = std::make_shared<
      safepower_agent::StateUpdater<safepower_agent_proto::SystemState>>(
      safepower_agent_proto::SystemState{}, /*final_state=*/false,
      max_state_bytes, "local");
  auto global_updater = std::make_shared<
      safepower_agent::StateUpdater<safepower_agent_proto::SystemState>>(
      safepower_agent_proto::SystemState{}, /*final_state=*/false,
      max_state_bytes, "global");

  auto manager = std::make_unique<safepower_agent::ActionContextManager>(
      local_updater, global_updater, read_only_mode);

  // Register the requested action (if valid) so StartAction/LoadSavedActions
  // can progress through the full ActionContext state machine.
  auto make_action_fn = [action_succeeds, action_disruptive]() {
    return [action_succeeds, action_disruptive](
               const safepower_agent_proto::Action& /*action*/,
               absl::AnyInvocable<void(absl::Status) &&> cb) {
      if (action_disruptive) {
        return;  // Disruptive actions intentionally do not invoke cb on OK.
      }
      if (action_succeeds) {
        std::move(cb)(absl::OkStatus());
      } else {
        std::move(cb)(absl::InternalError("fuzz action failed"));
      }
    };
  };

  (void)manager->RegisterAction(start_req.action(), make_action_fn());
  for (const auto& rec : saved_actions.saved_action_records()) {
    (void)manager->RegisterAction(rec.actions().original_request().action(),
                                  make_action_fn());
  }

  if (load_saved) {
    (void)manager->LoadSavedActions();
    ctx.fuzz_scheduler().Drain(16);
  }

  {
    safepower_agent::ServiceImpl service(
        local_updater, global_updater, std::move(manager));

    // Apply initial system state update.
    (void)service.SystemStateUpdate(state1);

    // Optionally exercise DisruptionManager RPC gating.
    if (test_disruption) {
      auto h1 = ctx.disruption_manager().OnDisruptionStart([] {});
      auto h2 = ctx.disruption_manager().OnDisruptionEnd([] {});
      (void)ctx.disruption_manager().ExpectDisruptionIn(absl::Seconds(10));
      ctx.fuzz_scheduler().Drain(8);
      (void)service.StartAction(start_req);
      (void)ctx.disruption_manager().CancelDisruption();
      ctx.fuzz_scheduler().Drain(8);
    }

    // Exercise StartAction + state transitions + timers + MonitorAction.
    (void)service.StartAction(start_req);
    ctx.fuzz_scheduler().Drain(16);

    (void)service.SystemStateUpdate(state2);
    ctx.advance_now(absl::Seconds(advance_sec));
    ctx.fuzz_scheduler().Drain(24);

    safepower_agent_proto::MonitorActionRequest mon_req;
    *mon_req.mutable_flight_record() = start_req.flight_record();
    (void)service.MonitorAction(mon_req);
    (void)service.MonitorState();

    safepower_agent_proto::GetSupportedActionsResponse sup_resp;
    service.GetSupportedActions(sup_resp);

    safepower_agent_proto::GetFeaturesResponse feat_resp;
    (void)service.GetFeatures(feat_resp);

    std::ostringstream oss;
    service.DumpSafepowerState(oss);

    // Push a couple of events before stopping cleanly (without starting Run).
    (void)service.PushEvent(
        safepower_agent::StateUpdateEvent{.is_local = true, .delta = state2});
    service.Stop();

    // Cancel all queued scheduler callbacks before ServiceImpl &
    // ActionContextManager are destroyed.
    ctx.fuzz_scheduler().CancelAll().IgnoreError();
  }

  return 0;
}
