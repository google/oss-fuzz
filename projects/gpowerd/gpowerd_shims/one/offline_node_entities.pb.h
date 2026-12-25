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

#ifndef SHIM_ONE_OFFLINE_NODE_ENTITIES_PB_H_
#define SHIM_ONE_OFFLINE_NODE_ENTITIES_PB_H_

#include <string>
#include <utility>

#include "one/resolved_entities.pb.h"

namespace production_msv {
namespace node_entities_proto {

class OfflineNodeEntityInformation {
 public:
  OfflineNodeEntityInformation() = default;
  OfflineNodeEntityInformation(const OfflineNodeEntityInformation&) = default;
  OfflineNodeEntityInformation(OfflineNodeEntityInformation&&) = default;
  OfflineNodeEntityInformation& operator=(const OfflineNodeEntityInformation&) =
      default;
  OfflineNodeEntityInformation& operator=(OfflineNodeEntityInformation&&) =
      default;

  const std::string& entity_tag() const { return entity_tag_; }
  void set_entity_tag(std::string v) { entity_tag_ = std::move(v); }

  bool has_resolved_config() const { return has_resolved_config_; }
  const ResolvedNodeEntityConfiguration& resolved_config() const {
    return resolved_config_;
  }
  ResolvedNodeEntityConfiguration* mutable_resolved_config() {
    has_resolved_config_ = true;
    return &resolved_config_;
  }

 private:
  std::string entity_tag_;
  bool has_resolved_config_ = false;
  ResolvedNodeEntityConfiguration resolved_config_;
};

}  // namespace node_entities_proto
}  // namespace production_msv

#endif  // SHIM_ONE_OFFLINE_NODE_ENTITIES_PB_H_
