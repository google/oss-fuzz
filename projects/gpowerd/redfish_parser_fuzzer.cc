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
#include <string>
#include <utility>

#include <fuzzer/FuzzedDataProvider.h>

#include "absl/functional/any_invocable.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/time/time.h"
#include "action.pb.h"
#include "action_context.h"
#include "bmc/http_client_interface.h"
#include "bmc/peripheral_action.h"
#include "bmc/redfish.h"
#include "bmc/redfish_client.h"
#include "bmc/register_actions_bmc.h"
#include "fuzz_common.h"
#include "nlohmann/json.hpp"
#include "safepower_agent_config.pb.h"
#include "state_updater.h"
#include "system_state.pb.h"

namespace safepower_agent {
namespace {

absl::StatusOr<nlohmann::json>* g_mock_redfish_response = nullptr;

class MockHttpClient : public HttpClientInterface {
 public:
  explicit MockHttpClient(absl::StatusOr<std::string> response)
      : response_(std::move(response)) {}

  absl::StatusOr<std::string> Perform(const HttpRequest& /*request*/) override {
    return response_;
  }

 private:
  absl::StatusOr<std::string> response_;
};

}  // namespace

// In-process stub for Redfish::Get / Redfish::Post used by register_actions_bmc.
namespace Redfish {

void Get(absl::string_view /*target*/,
         absl::AnyInvocable<void(absl::StatusOr<nlohmann::json>) &&> callback,
         absl::string_view /*ip*/, uint16_t /*port*/,
         absl::Duration /*timeout*/) {
  if (g_mock_redfish_response != nullptr) {
    std::move(callback)(*g_mock_redfish_response);
  } else {
    std::move(callback)(absl::UnavailableError("no mock response"));
  }
}

void Post(absl::string_view /*target*/,
          absl::AnyInvocable<void(absl::StatusOr<nlohmann::json>) &&> callback,
          const nlohmann::json& /*body*/, absl::string_view /*ip*/,
          uint16_t /*port*/, absl::Duration /*timeout*/) {
  if (g_mock_redfish_response != nullptr) {
    std::move(callback)(*g_mock_redfish_response);
  } else {
    std::move(callback)(absl::UnavailableError("no mock response"));
  }
}

}  // namespace Redfish
}  // namespace safepower_agent

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) {
  safepower_agent::fuzz::SilenceAbseilLogs();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;

  FuzzedDataProvider provider(data, size);
  uint8_t mode = provider.ConsumeIntegralInRange<uint8_t>(0, 3);

  switch (mode) {
    case 0: {
      // Directly fuzz GenericRedfishParser and ParsePeripheralActionResponse.
      bool inject_error = provider.ConsumeBool();
      std::string devpath = provider.ConsumeRandomLengthString(64);
      std::string raw_json = provider.ConsumeRemainingBytesAsString();

      if (inject_error) {
        (void)safepower_agent::GenericRedfishParser(
            absl::UnavailableError("injected error"));
      }
      nlohmann::json parsed = nlohmann::json::parse(
          raw_json, /*cb=*/nullptr, /*allow_exceptions=*/false);
      if (!parsed.is_discarded()) {
        (void)safepower_agent::GenericRedfishParser(parsed);
        (void)safepower_agent::ParsePeripheralActionResponse(parsed, devpath);
      }
      break;
    }

    case 1: {
      // Fuzz redfish::Get and redfish::Post through MockHttpClient.
      bool is_post = provider.ConsumeBool();
      bool http_error = provider.ConsumeBool();
      std::string target = provider.ConsumeRandomLengthString(64);
      std::string devpath = provider.ConsumeRandomLengthString(64);
      std::string resp_body = provider.ConsumeRemainingBytesAsString();

      absl::StatusOr<std::string> http_res =
          http_error ? absl::StatusOr<std::string>(
                           absl::UnavailableError("http fail"))
                     : absl::StatusOr<std::string>(resp_body);
      safepower_agent::MockHttpClient client(std::move(http_res));

      absl::StatusOr<nlohmann::json> res;
      if (is_post) {
        nlohmann::json req_body = {{"ResetType", "ForceRestart"},
                                   {"Devpaths", nlohmann::json::array({devpath})}};
        res = safepower_agent::redfish::Post(
            client, target, req_body, "127.0.0.1", 80, absl::Seconds(5));
      } else {
        res = safepower_agent::redfish::Get(
            client, target, "127.0.0.1", 80, absl::Seconds(5));
      }
      if (res.ok()) {
        (void)safepower_agent::ParsePeripheralActionResponse(*res, devpath);
      }
      (void)safepower_agent::GenericRedfishParser(std::move(res));
      break;
    }

    case 2: {
      // Fuzz ValidatePeripheralActionConfig with Action proto + JSON body.
      std::string action_name = provider.ConsumeRandomLengthString(32);
      std::string action_bytes = provider.ConsumeRandomLengthString(256);
      std::string json_bytes = provider.ConsumeRemainingBytesAsString();

      safepower_agent_proto::Action action;
      if (!action.ParseFromString(action_bytes)) {
        return 0;
      }
      nlohmann::json body = nlohmann::json::parse(
          json_bytes, /*cb=*/nullptr, /*allow_exceptions=*/false);
      if (body.is_discarded()) {
        return 0;
      }
      (void)safepower_agent::ValidatePeripheralActionConfig(
          action_name, action, body);
      break;
    }

    case 3: {
      // Fuzz RegisterActionFromConfig end-to-end with mocked Redfish::Post.
      auto& ctx = safepower_agent::fuzz::GetFuzzDaemonContext();
      std::string self_tag = provider.ConsumeBool() ? "node-self" : "";
      ctx.ResetForIteration(absl::FromUnixSeconds(1719657600), self_tag);

      std::string resp_json_str = provider.ConsumeRandomLengthString(512);
      std::string cfg_bytes = provider.ConsumeRemainingBytesAsString();

      safepower_agent_config::SafePowerAgentConfig config;
      if (!config.ParseFromString(cfg_bytes)) {
        return 0;
      }
      // Cap action_configs to keep each iteration fast.
      if (config.action_configs_size() > 8) {
        config.mutable_action_configs()->DeleteSubrange(
            8, config.action_configs_size() - 8);
      }

      nlohmann::json parsed_resp = nlohmann::json::parse(
          resp_json_str, /*cb=*/nullptr, /*allow_exceptions=*/false);
      absl::StatusOr<nlohmann::json> mock_resp =
          parsed_resp.is_discarded()
              ? absl::StatusOr<nlohmann::json>(
                    absl::InvalidArgumentError("bad json"))
              : absl::StatusOr<nlohmann::json>(std::move(parsed_resp));
      safepower_agent::g_mock_redfish_response = &mock_resp;

      auto local_u = std::make_shared<
          safepower_agent::StateUpdater<safepower_agent_proto::SystemState>>();
      auto global_u = std::make_shared<
          safepower_agent::StateUpdater<safepower_agent_proto::SystemState>>();
      safepower_agent::ActionContextManager manager(local_u, global_u);

      if (safepower_agent::RegisterActionFromConfig(&manager, config).ok() &&
          config.action_configs_size() > 0) {
        safepower_agent_proto::SystemState st;
        std::string tag = self_tag.empty() ? "node-1" : self_tag;
        (*st.mutable_node_state())[tag].mutable_boot_state()->set_boot_counter(
            1);
        global_u->UpdateState(st);
        safepower_agent_proto::StartActionRequest req;
        req.set_caller_cookie("fuzz");
        req.mutable_flight_record()->set_flight_name("fl");
        req.mutable_flight_record()->set_step_id("st");
        *req.mutable_action() = config.action_configs(0).action();
        if (req.action().target_component().node_entity_tag() == "@self" &&
            !self_tag.empty()) {
          req.mutable_action()
              ->mutable_target_component()
              ->set_node_entity_tag(self_tag);
        }
        auto* pre = req.mutable_precondition()->mutable_any_of();
        auto* sc = pre->add_conditions()->mutable_state_condition();
        sc->set_node_entity_tag(tag);
        sc->set_comparison_type(safepower_agent_proto::COMPARISON_TYPE_GE);
        sc->mutable_node_state()->mutable_boot_state()->set_boot_counter(1);
        auto* tc = pre->add_conditions()->mutable_timeout();
        tc->set_timeout_ms(1000);
        tc->set_abort(true);
        (void)manager.StartAction(std::move(req));
        ctx.fuzz_scheduler().Drain(16);
      }

      ctx.fuzz_scheduler().CancelAll().IgnoreError();
      safepower_agent::g_mock_redfish_response = nullptr;
      break;
    }
  }

  return 0;
}
