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

#ifndef GPOWERD_FUZZ_COMMON_H_
#define GPOWERD_FUZZ_COMMON_H_

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <utility>

#include "absl/base/log_severity.h"
#include "absl/container/flat_hash_map.h"
#include "absl/functional/any_invocable.h"
#include "absl/log/globals.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/time/time.h"
#include "daemon_context.h"
#include "persistent_storage.h"
#include "safepower_agent.pb.h"
#include "scheduler_interface.h"
#include "state_persistence.pb.h"

namespace safepower_agent {
namespace fuzz {

inline void SilenceAbseilLogs() {
  absl::SetStderrThreshold(absl::LogSeverityAtLeast::kFatal);
}

// Deterministic, single-threaded in-process scheduler for fuzzing.
class FuzzScheduler : public SchedulerInterface {
 public:
  absl::Status PeriodicCall(absl::AnyInvocable<void()> fn,
                            absl::Duration /*interval*/,
                            absl::string_view name) override {
    if (fail_next_) {
      fail_next_ = false;
      return absl::UnavailableError("fuzz periodic failure");
    }
    std::string key(name);
    if (pending_.contains(key)) {
      return absl::AlreadyExistsError("duplicate task");
    }
    pending_.emplace(key, [f = std::move(fn)]() mutable { f(); });
    order_.push_back(std::move(key));
    return absl::OkStatus();
  }

  absl::Status DelayCall(absl::AnyInvocable<void() &&> fn,
                         absl::Duration /*wait_duration*/,
                         absl::string_view name) override {
    if (fail_next_) {
      fail_next_ = false;
      return absl::UnavailableError("fuzz delay failure");
    }
    std::string key(name);
    if (pending_.contains(key)) {
      return absl::AlreadyExistsError("duplicate task");
    }
    pending_.emplace(key, std::move(fn));
    order_.push_back(std::move(key));
    return absl::OkStatus();
  }

  absl::Status CancelCall(absl::string_view name) override {
    auto it = pending_.find(name);
    if (it == pending_.end()) {
      return absl::NotFoundError("task not found");
    }
    pending_.erase(it);
    return absl::OkStatus();
  }

  absl::Status CancelAll() override {
    pending_.clear();
    order_.clear();
    return absl::OkStatus();
  }

  absl::Status Shutdown() override { return CancelAll(); }

  void Drain(size_t max_steps = 32) {
    size_t steps = 0;
    while (!order_.empty() && steps < max_steps) {
      std::string key = std::move(order_.front());
      order_.pop_front();
      auto it = pending_.find(key);
      if (it == pending_.end()) {
        continue;
      }
      auto fn = std::move(it->second);
      pending_.erase(it);
      ++steps;
      if (fn != nullptr) {
        std::move(fn)();
      }
    }
  }

  void set_fail_next(bool v) { fail_next_ = v; }

 private:
  absl::flat_hash_map<std::string, absl::AnyInvocable<void() &&>> pending_;
  std::deque<std::string> order_;
  bool fail_next_ = false;
};

class FuzzPersistentStorage : public PersistentStorageManager {
 public:
  absl::Status WriteSavedActionsChange(
      const safepower_agent_persistence_proto::SavedActions& actions) override {
    if (fail_write_) {
      return absl::UnavailableError("fuzz write error");
    }
    for (const auto& rec : actions.saved_action_records()) {
      if (saved_.saved_action_records_size() < 16) {
        *saved_.add_saved_action_records() = rec;
      }
    }
    return absl::OkStatus();
  }

  absl::StatusOr<safepower_agent_persistence_proto::SavedActions>
  ReadSavedActions() override {
    if (fail_read_) {
      return absl::UnavailableError("fuzz read error");
    }
    return saved_;
  }

  absl::Status InitializeSavedActions() override { return absl::OkStatus(); }

  void Reset(safepower_agent_persistence_proto::SavedActions initial = {},
             bool fail_read = false, bool fail_write = false) {
    saved_ = std::move(initial);
    fail_read_ = fail_read;
    fail_write_ = fail_write;
  }

 private:
  safepower_agent_persistence_proto::SavedActions saved_;
  bool fail_read_ = false;
  bool fail_write_ = false;
};

class FuzzDaemonContext : public DaemonContext {
 public:
  FuzzDaemonContext() = default;

  absl::Time now() const override { return now_; }
  void set_now(absl::Time t) { now_ = t; }
  void advance_now(absl::Duration d) { now_ += d; }

  uint64_t epoch_ms() override { return epoch_ms_; }
  void set_epoch_ms(uint64_t e) { epoch_ms_ = e; }

  SchedulerInterface& scheduler() override { return scheduler_; }
  FuzzScheduler& fuzz_scheduler() { return scheduler_; }

  PersistentStorageManager& persistent_storage_manager() override {
    return storage_;
  }
  FuzzPersistentStorage& fuzz_storage() { return storage_; }

  absl::StatusOr<safepower_agent_proto::BuildInfo> GetBuildInfo()
      const override {
    if (return_unimplemented_build_info_) {
      return absl::UnimplementedError("no build info");
    }
    safepower_agent_proto::BuildInfo info;
    info.set_build_cl(12345);
    info.set_version("fuzz-1.0");
    return info;
  }
  void set_return_unimplemented_build_info(bool v) {
    return_unimplemented_build_info_ = v;
  }

  void ResetForIteration(absl::Time now_time, std::string entity_tag = "node-1") {
    scheduler_.CancelAll().IgnoreError();
    scheduler_.set_fail_next(false);
    disruption_manager().CancelDisruption().IgnoreError();
    scheduler_.CancelAll().IgnoreError();
    storage_.Reset();
    now_ = now_time;
    epoch_ms_ = 1000;
    return_unimplemented_build_info_ = false;

    production_msv::node_entities_proto::OfflineNodeEntityInformation info;
    info.set_entity_tag(std::move(entity_tag));
    auto* cfg = info.mutable_resolved_config();
    cfg->set_machine_name("fuzz-machine");
    cfg->set_entity_configuration_tag("fuzz-cfg");
    set_offline_node_entities(std::move(info));

    safepower_agent_config::SafePowerAgentConfig config;
    config.mutable_condition_validation_options()->set_max_boots(10);
    config.mutable_condition_validation_options()->set_max_timeout_seconds(3600);
    set_config(std::move(config));
  }

 private:
  FuzzScheduler scheduler_;
  FuzzPersistentStorage storage_;
  absl::Time now_ = absl::FromUnixSeconds(1719657600);
  uint64_t epoch_ms_ = 1000;
  bool return_unimplemented_build_info_ = false;
};

inline FuzzDaemonContext& GetFuzzDaemonContext() {
  static auto* ctx = new FuzzDaemonContext();
  return *ctx;
}

}  // namespace fuzz
}  // namespace safepower_agent

#endif  // GPOWERD_FUZZ_COMMON_H_
