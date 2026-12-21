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

#ifndef SHIM_ONE_NODE_ENTITIES_API_PB_H_
#define SHIM_ONE_NODE_ENTITIES_API_PB_H_

#include <string>

namespace net_model_unm {
namespace proto {

enum NodeOperatingSystemType {
  NOST_UNKNOWN = 0,
  NOST_NODEOS = 1,
};

inline std::string NodeOperatingSystemType_Name(NodeOperatingSystemType val) {
  switch (val) {
    case NOST_NODEOS:
      return "NOST_NODEOS";
    default:
      return "NOST_UNKNOWN";
  }
}

}  // namespace proto
}  // namespace net_model_unm

#endif  // SHIM_ONE_NODE_ENTITIES_API_PB_H_
