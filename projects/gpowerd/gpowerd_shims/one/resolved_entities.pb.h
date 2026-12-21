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

#ifndef SHIM_ONE_RESOLVED_ENTITIES_PB_H_
#define SHIM_ONE_RESOLVED_ENTITIES_PB_H_

#include <cstdint>
#include <map>
#include <string>
#include <utility>

#include "one/node_entities_api.pb.h"

namespace production_msv {
namespace node_entities_proto {

class NodeTypeInfo {
 public:
  bool is_control() const { return is_control_; }
  void set_is_control(bool v) { is_control_ = v; }

  net_model_unm::proto::NodeOperatingSystemType os_type() const {
    return os_type_;
  }
  void set_os_type(net_model_unm::proto::NodeOperatingSystemType v) {
    os_type_ = v;
  }

 private:
  bool is_control_ = false;
  net_model_unm::proto::NodeOperatingSystemType os_type_ =
      net_model_unm::proto::NOST_UNKNOWN;
};

class ResolvedNodeEntity {
 public:
  const std::string& hostname() const { return hostname_; }
  void set_hostname(std::string v) { hostname_ = std::move(v); }

  const std::string& tag() const { return tag_; }
  void set_tag(std::string v) { tag_ = std::move(v); }

  uint64_t ip_low64() const { return ip_low64_; }
  void set_ip_low64(uint64_t v) { ip_low64_ = v; }

  const NodeTypeInfo& node_type_info() const { return node_type_info_; }
  NodeTypeInfo* mutable_node_type_info() { return &node_type_info_; }

 private:
  std::string hostname_;
  std::string tag_;
  uint64_t ip_low64_ = 0;
  NodeTypeInfo node_type_info_;
};

class ResolvedNodeEntityConfiguration {
 public:
  const std::string& machine_name() const { return machine_name_; }
  void set_machine_name(std::string v) { machine_name_ = std::move(v); }

  const std::string& entity_configuration_tag() const {
    return entity_configuration_tag_;
  }
  void set_entity_configuration_tag(std::string v) {
    entity_configuration_tag_ = std::move(v);
  }

  const std::map<std::string, ResolvedNodeEntity>& entities() const {
    return entities_;
  }
  std::map<std::string, ResolvedNodeEntity>* mutable_entities() {
    return &entities_;
  }

 private:
  std::string machine_name_;
  std::string entity_configuration_tag_;
  std::map<std::string, ResolvedNodeEntity> entities_;
};

}  // namespace node_entities_proto
}  // namespace production_msv

#endif  // SHIM_ONE_RESOLVED_ENTITIES_PB_H_
