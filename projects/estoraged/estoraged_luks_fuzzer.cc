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

#include <fuzzer/FuzzedDataProvider.h>
#include <linux/mmc/ioctl.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include "estoraged.hpp"
#include "fuzzer_common.hpp"
#include "fuzzer_stubs.hpp"
#include "runCommand.hpp"

namespace {

using sdbusplus::xyz::openbmc_project::Inventory::Item::server::Volume;

// Mock Fd implementing MMC_IOC_CMD for EStoraged::enableBackgroundOperation.
class FuzzerBkopsFd : public stdplus::Fd {
 public:
  FuzzerBkopsFd(std::array<uint8_t, 512> ext_csd, int first_ret, int second_ret)
      : ext_csd_(ext_csd), first_ret_(first_ret), second_ret_(second_ret) {}

  std::span<const std::byte> write(std::span<const std::byte> data) override {
    return data;
  }

  std::span<std::byte> read(std::span<std::byte> buf) override { return buf; }

  int ioctl(unsigned long request, void* data) override {
    if (request != MMC_IOC_CMD || data == nullptr) {
      return -1;
    }
    ++calls_;
    if (calls_ == 1) {
      auto* cmd = static_cast<struct mmc_ioc_cmd*>(data);
      if (cmd->data_ptr != 0 && cmd->blksz == 512) {
        std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(cmd->data_ptr)),
                    ext_csd_.data(), ext_csd_.size());
      }
      return first_ret_;
    }
    return second_ret_;
  }

 private:
  std::array<uint8_t, 512> ext_csd_;
  int first_ret_;
  int second_ret_;
  int calls_ = 0;
};

class FuzzerCryptsetup : public estoraged::CryptsetupInterface {
 public:
  FuzzerCryptsetup(FuzzedDataProvider& fdp, std::filesystem::path mapper_dir)
      : fdp_(fdp), mapper_dir_(std::move(mapper_dir)) {}

  int cryptFormat(struct crypt_device*, const char*, const char*, const char*,
                  const char*, const char*, size_t, void*) override {
    return consumeStatus();
  }

  int cryptKeyslotChangeByPassphrase(struct crypt_device*, int, int,
                                     const char*, size_t, const char*,
                                     size_t) override {
    return consumeStatus();
  }

  int cryptKeyslotAddByVolumeKey(struct crypt_device*, int, const char*, size_t,
                                 const char*, size_t) override {
    return consumeStatus();
  }

  int cryptLoad(struct crypt_device*, const char*, void*) override {
    return consumeStatus();
  }

  int cryptActivateByPassphrase(struct crypt_device*, const char* name, int,
                                const char*, size_t, uint32_t) override {
    int ret = consumeStatus();
    if (ret == 0 && name != nullptr && !mapper_dir_.empty()) {
      std::error_code ec;
      std::filesystem::create_directories(mapper_dir_, ec);
      estoraged_fuzz::writeFileBytes(
          mapper_dir_ / estoraged_fuzz::sanitizeName(name, "luks"), "1");
    }
    return ret;
  }

  int cryptDeactivate(struct crypt_device*, const char* name) override {
    int ret = consumeStatus();
    if (ret == 0 && name != nullptr && !mapper_dir_.empty()) {
      std::error_code ec;
      std::filesystem::remove(
          mapper_dir_ / estoraged_fuzz::sanitizeName(name, "luks"), ec);
    }
    return ret;
  }

  int cryptKeyslotDestroy(struct crypt_device*, int) override {
    return consumeStatus();
  }

  int cryptKeySlotMax(const char*) override {
    return fdp_.ConsumeIntegralInRange<int>(-1, 8);
  }

  crypt_keyslot_info cryptKeySlotStatus(struct crypt_device*, int) override {
    static constexpr crypt_keyslot_info kStatuses[] = {
        CRYPT_SLOT_INVALID, CRYPT_SLOT_INACTIVE, CRYPT_SLOT_ACTIVE,
        CRYPT_SLOT_ACTIVE_LAST, CRYPT_SLOT_UNBOUND};
    return kStatuses[fdp_.ConsumeIntegralInRange<size_t>(0, 4)];
  }

  std::string cryptGetDir() override { return mapper_dir_.string(); }

 private:
  int consumeStatus() {
    // Bias slightly toward success so multi-step flows progress deeper.
    return fdp_.ConsumeIntegralInRange<int>(0, 3) == 0 ? -1 : 0;
  }

  FuzzedDataProvider& fdp_;
  std::filesystem::path mapper_dir_;
};

class FuzzerFilesystem : public estoraged::FilesystemInterface {
 public:
  explicit FuzzerFilesystem(FuzzedDataProvider& fdp) : fdp_(fdp) {}

  int runMkfs(std::initializer_list<std::string_view>) override {
    return fdp_.ConsumeIntegralInRange<int>(0, 3) == 0 ? -1 : 0;
  }

  int doMount(const char*, const char*, const char*, unsigned long,
              const void*) override {
    int ret = fdp_.ConsumeIntegralInRange<int>(0, 3) == 0 ? -1 : 0;
    if (ret != 0) {
      setFuzzErrno();
    }
    return ret;
  }

  int doUnmount(const char*) override {
    int ret = fdp_.ConsumeIntegralInRange<int>(0, 2) == 0 ? -1 : 0;
    if (ret != 0) {
      setFuzzErrno();
    }
    return ret;
  }

  bool createDirectory(const std::filesystem::path&) override {
    return fdp_.ConsumeIntegralInRange<int>(0, 3) != 0;
  }

  int removeDirectory(const std::filesystem::path&) override {
    int ret = fdp_.ConsumeIntegralInRange<int>(0, 2) == 0 ? -1 : 0;
    if (ret != 0) {
      setFuzzErrno();
    }
    return ret;
  }

  bool directoryExists(const std::filesystem::path&) override {
    return fdp_.ConsumeBool();
  }

  int runFsck(std::initializer_list<std::string_view>) override {
    static constexpr int kFsckCodes[] = {-1, 0, 1, 2, 4, 8};
    return kFsckCodes[fdp_.ConsumeIntegralInRange<size_t>(0, 5)];
  }

 private:
  void setFuzzErrno() {
    static constexpr int kErrnos[] = {EINVAL, ENOENT, EBUSY, EIO, EACCES};
    errno = kErrnos[fdp_.ConsumeIntegralInRange<size_t>(0, 4)];
  }

  FuzzedDataProvider& fdp_;
};

std::unique_ptr<stdplus::Fd> makeBkopsFd(FuzzedDataProvider& fdp) {
  if (fdp.ConsumeBool()) {
    return nullptr;
  }
  std::array<uint8_t, 512> ext_csd{};
  // Populate key EXT_CSD fields plus a few arbitrary offsets.
  ext_csd[502] = fdp.ConsumeIntegral<uint8_t>();  // EXT_CSD_BKOPS_SUPPORT
  ext_csd[163] = fdp.ConsumeIntegral<uint8_t>();  // EXT_CSD_BKOPS_EN
  int first_ret = fdp.ConsumeBool() ? 0 : 1;
  int second_ret = fdp.ConsumeBool() ? 0 : 1;
  return std::make_unique<FuzzerBkopsFd>(ext_csd, first_ret, second_ret);
}

std::vector<uint8_t> consumePassword(FuzzedDataProvider& fdp) {
  if (fdp.ConsumeIntegralInRange<int>(0, 4) == 0) {
    return {};
  }
  size_t len = fdp.ConsumeIntegralInRange<size_t>(1, 32);
  return fdp.ConsumeBytes<uint8_t>(len);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) {
    return 0;
  }

  const auto& base = estoraged_fuzz::scratchDir();
  if (base.empty()) {
    return 0;
  }

  FuzzedDataProvider fdp(data, size);

  auto& st = estoraged_fuzz::stubState();
  st.reset();
  st.rand_seed = fdp.ConsumeIntegral<uint64_t>();
  st.rand_fail = (fdp.ConsumeIntegralInRange<int>(0, 7) == 0);
  st.init_ret = (fdp.ConsumeIntegralInRange<int>(0, 7) == 0) ? -1 : 0;
  st.init_null_handle = (fdp.ConsumeIntegralInRange<int>(0, 7) == 0);
  st.load_ret = fdp.ConsumeBool() ? 0 : -1;
  st.max_slots = fdp.ConsumeIntegralInRange<int>(-1, 8);

  auto& open_cfg = stdplus::fd::fuzzOpenConfig();
  open_cfg = {};
  open_cfg.block_size_bytes = fdp.ConsumeIntegralInRange<uint64_t>(0, 2048);
  open_cfg.ioctl_ret = fdp.ConsumeIntegralInRange<int>(-1, 1);
  open_cfg.fail_open = (fdp.ConsumeIntegralInRange<int>(0, 7) == 0);
  open_cfg.fail_ioctl = (fdp.ConsumeIntegralInRange<int>(0, 7) == 0);
  open_cfg.raw_fd = -1;

  std::filesystem::path mapper_dir = base / "mapper";
  std::error_code ec;
  std::filesystem::create_directories(mapper_dir, ec);

  std::string luks_name = estoraged_fuzz::sanitizeName(
      fdp.ConsumeRandomLengthString(16), "luks_fuzz");
  std::string config_path = fdp.ConsumeRandomLengthString(48);
  if (config_path.empty()) {
    config_path = "/xyz/openbmc_project/inventory/system/board/b0/emmc";
  }
  std::string dev_path = "/dev/" + estoraged_fuzz::sanitizeName(
                                       fdp.ConsumeRandomLengthString(12),
                                       "mmcblk0");
  uint64_t drive_size = fdp.ConsumeIntegral<uint64_t>();
  uint8_t life_time = fdp.ConsumeIntegral<uint8_t>();
  std::string part_num = fdp.ConsumeRandomLengthString(16);
  std::string serial_num = fdp.ConsumeRandomLengthString(16);
  std::string loc_code =
      fdp.ConsumeBool() ? fdp.ConsumeRandomLengthString(16) : std::string();
  uint64_t max_geom = fdp.ConsumeIntegral<uint64_t>();
  uint64_t min_geom = fdp.ConsumeIntegral<uint64_t>();
  std::string drive_type = fdp.ConsumeRandomLengthString(12);
  std::string drive_proto = fdp.ConsumeRandomLengthString(12);

  sdbusplus::asio::object_server obj_server;
  auto crypt_iface = std::make_unique<FuzzerCryptsetup>(fdp, mapper_dir);
  auto fs_iface = std::make_unique<FuzzerFilesystem>(fdp);

  {
    estoraged::EStoraged obj(
        makeBkopsFd(fdp), obj_server, config_path, dev_path, luks_name,
        drive_size, life_time, part_num, serial_num, loc_code, max_geom,
        min_geom, drive_type, drive_proto, std::move(crypt_iface),
        std::move(fs_iface));

    auto vol_iface =
        obj_server.find_interface("xyz.openbmc_project.Inventory.Item.Volume");
    auto drv_iface =
        obj_server.find_interface("xyz.openbmc_project.Inventory.Item.Drive");

    size_t steps = fdp.ConsumeIntegralInRange<size_t>(1, 12);
    for (size_t i = 0; i < steps && fdp.remaining_bytes() > 0; ++i) {
      uint8_t op = fdp.ConsumeIntegralInRange<uint8_t>(0, 7);
      bool via_dbus = fdp.ConsumeBool();
      try {
        switch (op) {
          case 0: {
            auto pw = consumePassword(fdp);
            auto fs_type = fdp.ConsumeIntegralInRange<int>(0, 3) == 0
                               ? Volume::FilesystemType::other
                               : Volume::FilesystemType::ext4;
            if (via_dbus && vol_iface) {
              vol_iface->call_method<void, std::vector<uint8_t>&,
                                     Volume::FilesystemType>("FormatLuks", pw,
                                                             fs_type);
            } else {
              obj.formatLuks(pw, fs_type);
            }
            break;
          }
          case 1: {
            auto pw = consumePassword(fdp);
            if (via_dbus && vol_iface) {
              vol_iface->call_method<void, std::vector<uint8_t>&>("Unlock", pw);
            } else {
              obj.unlock(pw);
            }
            break;
          }
          case 2: {
            if (via_dbus && vol_iface) {
              vol_iface->call_method<void>("Lock");
            } else {
              obj.lock();
            }
            break;
          }
          case 3: {
            auto old_pw = consumePassword(fdp);
            auto new_pw = consumePassword(fdp);
            if (via_dbus && vol_iface) {
              vol_iface->call_method<void, std::vector<uint8_t>&,
                                     std::vector<uint8_t>&>("ChangePassword",
                                                            old_pw, new_pw);
            } else {
              obj.changePassword(old_pw, new_pw);
            }
            break;
          }
          case 4: {
            auto method = static_cast<Volume::EraseMethod>(
                fdp.ConsumeIntegralInRange<int>(0, 8));
            if (via_dbus && vol_iface) {
              vol_iface->call_method<void, Volume::EraseMethod>("Erase",
                                                                method);
            } else {
              obj.erase(method);
            }
            break;
          }
          case 5: {
            if (vol_iface) {
              vol_iface->read_property("Locked");
            }
            if (drv_iface) {
              drv_iface->read_property("Locked");
              drv_iface->read_property("EncryptionStatus");
            }
            (void)obj.isLocked();
            (void)obj.getMountPoint();
            (void)obj.getCryptDevicePath();
            break;
          }
          case 6: {
            (void)estoraged::EStoraged::enableBackgroundOperation(
                makeBkopsFd(fdp), dev_path);
            break;
          }
          case 7: {
            // Exercise safe non-forking Filesystem directory helpers and
            // runCommand({}) empty-argv validation.
            estoraged::Filesystem real_fs;
            std::filesystem::path dir =
                base / "fs_dir" /
                estoraged_fuzz::sanitizeName(fdp.ConsumeRandomLengthString(8),
                                             "sub");
            std::filesystem::create_directories(base / "fs_dir", ec);
            (void)real_fs.directoryExists(dir);
            (void)real_fs.createDirectory(dir);
            (void)real_fs.directoryExists(dir);
            (void)real_fs.removeDirectory(dir);
            (void)estoraged::runCommand(std::span<const std::string_view>{});
            break;
          }
        }
      } catch (...) {
      }
    }
  }

  // Ensure no mapped marker file leaks across iterations.
  std::filesystem::remove(mapper_dir / luks_name, ec);
  return 0;
}
