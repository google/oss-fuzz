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

#ifndef SHIM_INVENTORY_ITEM_VOLUME_SERVER_HPP
#define SHIM_INVENTORY_ITEM_VOLUME_SERVER_HPP

namespace sdbusplus {
namespace xyz {
namespace openbmc_project {
namespace Inventory {
namespace Item {
namespace server {

class Volume {
 public:
  enum class FilesystemType {
    ext4,
    other,
  };

  enum class EraseMethod {
    CryptoErase,
    VerifyGeometry,
    LogicalOverWrite,
    LogicalVerify,
    VendorSanitize,
    ZeroOverWrite,
    ZeroVerify,
    SecuredLocked,
  };
};

}  // namespace server
}  // namespace Item
}  // namespace Inventory
}  // namespace openbmc_project
}  // namespace xyz

namespace server {
namespace xyz {
namespace openbmc_project {
namespace inventory {
namespace item {
using Volume =
    sdbusplus::xyz::openbmc_project::Inventory::Item::server::Volume;
}  // namespace item
}  // namespace inventory
}  // namespace openbmc_project
}  // namespace xyz
}  // namespace server
}  // namespace sdbusplus

#endif  // SHIM_INVENTORY_ITEM_VOLUME_SERVER_HPP
