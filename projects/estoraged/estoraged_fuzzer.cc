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

#include <fcntl.h>
#include <fuzzer/FuzzedDataProvider.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include "cryptErase.hpp"
#include "fuzzer_common.hpp"
#include "fuzzer_stubs.hpp"
#include "pattern.hpp"
#include "sanitize.hpp"
#include "util.hpp"
#include "verifyDriveGeometry.hpp"
#include "zero.hpp"

namespace {

constexpr size_t kMaxBlockPlusSlack = (1024 * 1024) + 16;

// Configurable in-memory Fd for exercising Pattern and Zero erase paths.
class FuzzerIoFd : public stdplus::fd::Fd {
 public:
  FuzzerIoFd(uint8_t write_mode, uint8_t read_mode)
      : write_mode_(write_mode), read_mode_(read_mode) {}

  std::span<const std::byte> write(std::span<const std::byte> data) override {
    if (write_mode_ == 1) {
      throw std::system_error(EIO, std::generic_category(), "fuzz write");
    }
    if (write_mode_ == 2) {
      static const std::vector<std::byte> kOverflow(kMaxBlockPlusSlack);
      size_t over = std::min(data.size() + 1, kOverflow.size());
      return std::span<const std::byte>(kOverflow.data(), over);
    }
    if (write_mode_ == 0xFF) {
      return {};
    }
    size_t n = data.size();
    if (write_mode_ == 0xFE && !did_partial_write_ && n > 1) {
      did_partial_write_ = true;
      n = std::min<size_t>(128, n / 2);
    }
    buffer_.insert(buffer_.end(), data.begin(), data.begin() + n);
    return data.subspan(0, n);
  }

  std::span<std::byte> read(std::span<std::byte> buf) override {
    if (read_mode_ == 1) {
      throw std::system_error(EIO, std::generic_category(), "fuzz read");
    }
    if (read_mode_ == 2) {
      static std::vector<std::byte> kOverflow(kMaxBlockPlusSlack);
      size_t over = std::min(buf.size() + 1, kOverflow.size());
      return std::span<std::byte>(kOverflow.data(), over);
    }
    if (read_mode_ == 0xFF) {
      return {};
    }
    if (read_offset_ >= buffer_.size()) {
      // Throw immediately on EOF instead of sleeping 32ms per iteration.
      throw std::runtime_error("fuzz eof");
    }
    size_t avail = std::min(buf.size(), buffer_.size() - read_offset_);
    if (read_mode_ == 0xFE && !did_partial_read_ && avail > 1) {
      did_partial_read_ = true;
      avail = std::min<size_t>(128, avail / 2);
    }
    std::memcpy(buf.data(), buffer_.data() + read_offset_, avail);
    read_offset_ += avail;
    return buf.subspan(0, avail);
  }

  int ioctl(unsigned long request, void* data) override {
    if (request == BLKGETSIZE64 && data != nullptr) {
      *reinterpret_cast<uint64_t*>(data) = buffer_.size();
    }
    return 0;
  }

  std::vector<std::byte>& buffer() { return buffer_; }
  void resetRead() {
    read_offset_ = 0;
    did_partial_read_ = false;
  }

 private:
  uint8_t write_mode_;
  uint8_t read_mode_;
  bool did_partial_write_ = false;
  bool did_partial_read_ = false;
  size_t read_offset_ = 0;
  std::vector<std::byte> buffer_;
};

class FuzzerIoctlWrapper : public estoraged::IOCTLWrapperInterface {
 public:
  FuzzerIoctlWrapper(int multi_ret, int single_ret, bool multi_throw,
                     bool single_throw)
      : multi_ret_(multi_ret),
        single_ret_(single_ret),
        multi_throw_(multi_throw),
        single_throw_(single_throw) {}

  int doIoctl(std::string_view, unsigned long, struct mmc_ioc_cmd&) override {
    if (single_throw_) {
      throw std::runtime_error("fuzz ioctl");
    }
    return single_ret_;
  }

  int doIoctlMulti(std::string_view, unsigned long,
                   struct estoraged::MmcIoMultiCmdErase&) override {
    if (multi_throw_) {
      throw std::runtime_error("fuzz ioctl multi");
    }
    return multi_ret_;
  }

 private:
  int multi_ret_;
  int single_ret_;
  bool multi_throw_;
  bool single_throw_;
};

void fuzzUtil(FuzzedDataProvider& fdp) {
  const auto& base = estoraged_fuzz::scratchDir();
  if (base.empty()) {
    return;
  }

  uint8_t sub = fdp.ConsumeIntegralInRange<uint8_t>(0, 4);

  if (sub == 0 || sub == 4) {
    std::filesystem::path sysfsDir = base / "sysfs";
    std::error_code ec;
    std::filesystem::create_directories(sysfsDir, ec);

    if (fdp.ConsumeBool()) {
      estoraged_fuzz::writeFileBytes(sysfsDir / "life_time",
                                     fdp.ConsumeRandomLengthString(64));
    } else {
      std::filesystem::remove(sysfsDir / "life_time", ec);
    }

    if (fdp.ConsumeBool()) {
      estoraged_fuzz::writeFileBytes(sysfsDir / "name",
                                     fdp.ConsumeRandomLengthString(64));
    } else {
      std::filesystem::remove(sysfsDir / "name", ec);
    }

    if (fdp.ConsumeBool()) {
      estoraged_fuzz::writeFileBytes(sysfsDir / "serial",
                                     fdp.ConsumeRandomLengthString(64));
    } else {
      std::filesystem::remove(sysfsDir / "serial", ec);
    }

    (void)estoraged::util::findPredictedMediaLifeLeftPercent(sysfsDir.string());
    (void)estoraged::util::getPartNumber(sysfsDir);
    (void)estoraged::util::getSerialNumber(sysfsDir);
  }

  if (sub == 1 || sub == 4) {
    std::filesystem::path searchDir = base / "sysblock";
    bool missingDir = fdp.ConsumeBool();
    if (!missingDir) {
      estoraged_fuzz::populateSearchDir(searchDir, fdp);
    } else {
      searchDir = base / "nonexistent_dir";
    }
    estoraged::StorageData data = estoraged_fuzz::consumeStorageData(fdp);
    (void)estoraged::util::findDevice(data, searchDir);
  }

  if (sub == 2 || sub == 4) {
    auto& cfg = stdplus::fd::fuzzOpenConfig();
    cfg.block_size_bytes = fdp.ConsumeIntegral<uint64_t>();
    cfg.fail_open = fdp.ConsumeBool();
    cfg.fail_ioctl = fdp.ConsumeBool();
    cfg.fail_direct_einval = fdp.ConsumeBool();
    cfg.fail_direct_other = fdp.ConsumeBool();

    try {
      (void)estoraged::util::findSizeOfBlockDevice("/dev/fuzzblk");
    } catch (...) {
    }

    auto access = static_cast<stdplus::fd::OpenAccess>(
        fdp.ConsumeIntegralInRange<int>(0, 2));
    try {
      (void)estoraged::util::openBlockDeviceDirect("/dev/fuzzblk", access);
    } catch (...) {
    }
  }

  if (sub == 3 || sub == 4) {
    if (fdp.ConsumeBool()) {
      std::filesystem::path syncFile = base / "sync_file";
      estoraged_fuzz::writeFileBytes(syncFile, "x");
      int fd = ::open(syncFile.c_str(), O_RDWR);
      if (fd >= 0) {
        try {
          estoraged::util::syncBlockDevice(fd, syncFile.string());
        } catch (...) {
        }
        try {
          estoraged::util::dropBlockDeviceCache(fd, syncFile.string());
        } catch (...) {
        }
        ::close(fd);
      }
    } else {
      try {
        estoraged::util::syncBlockDevice(-1, "/dev/invalid");
      } catch (...) {
      }
      try {
        estoraged::util::dropBlockDeviceCache(-1, "/dev/invalid");
      } catch (...) {
      }
    }
  }
}

void fuzzPattern(FuzzedDataProvider& fdp) {
  uint64_t write_seed = fdp.ConsumeIntegral<uint64_t>();
  uint64_t verify_seed =
      fdp.ConsumeBool() ? write_seed : fdp.ConsumeIntegral<uint64_t>();
  uint64_t drive_size = fdp.ConsumeIntegralInRange<uint64_t>(0, 8192);
  if (fdp.ConsumeIntegral<uint8_t>() == 0xAA) {
    // Exercise multi-block (2-block) direct I/O path occasionally.
    drive_size += 1024 * 1024;
  }

  uint8_t write_mode = fdp.ConsumeIntegral<uint8_t>();
  uint8_t read_mode = fdp.ConsumeIntegral<uint8_t>();
  bool corrupt_byte = fdp.ConsumeBool();
  uint32_t corrupt_offset = fdp.ConsumeIntegral<uint32_t>();
  uint8_t corrupt_xor = fdp.ConsumeIntegral<uint8_t>();

  FuzzerIoFd fd(write_mode, read_mode);
  estoraged::Pattern writer("/dev/fuzzblk", write_seed);
  try {
    writer.writePattern(drive_size, fd);
  } catch (...) {
  }

  if (fd.buffer().empty() && fdp.remaining_bytes() > 0) {
    auto rem = fdp.ConsumeRemainingBytes<uint8_t>();
    fd.buffer().resize(rem.size());
    std::memcpy(fd.buffer().data(), rem.data(), rem.size());
  }
  if (corrupt_byte && !fd.buffer().empty()) {
    size_t idx = corrupt_offset % fd.buffer().size();
    fd.buffer()[idx] ^= std::byte{corrupt_xor ? corrupt_xor : uint8_t{1}};
  }

  fd.resetRead();
  estoraged::Pattern verifier("/dev/fuzzblk", verify_seed);
  try {
    verifier.verifyPattern(drive_size, fd);
  } catch (...) {
  }
}

void fuzzZero(FuzzedDataProvider& fdp) {
  uint64_t drive_size = fdp.ConsumeIntegralInRange<uint64_t>(0, 8192);
  if (fdp.ConsumeIntegral<uint8_t>() == 0xAA) {
    drive_size += 1024 * 1024;
  }

  uint8_t write_mode = fdp.ConsumeIntegral<uint8_t>();
  uint8_t read_mode = fdp.ConsumeIntegral<uint8_t>();
  uint8_t corrupt_kind = fdp.ConsumeIntegralInRange<uint8_t>(0, 3);
  uint32_t corrupt_offset = fdp.ConsumeIntegral<uint32_t>();

  FuzzerIoFd fd(write_mode, read_mode);
  estoraged::Zero zero("/dev/fuzzblk");
  try {
    zero.writeZero(drive_size, fd);
  } catch (...) {
  }

  if (fd.buffer().empty() && fdp.remaining_bytes() > 0) {
    auto rem = fdp.ConsumeRemainingBytes<uint8_t>();
    fd.buffer().resize(rem.size());
    std::memcpy(fd.buffer().data(), rem.data(), rem.size());
  }
  if (!fd.buffer().empty()) {
    if (corrupt_kind == 1) {
      fd.buffer()[0] = std::byte{0x5A};
    } else if (corrupt_kind == 2 && fd.buffer().size() > 1) {
      size_t idx = 1 + (corrupt_offset % (fd.buffer().size() - 1));
      fd.buffer()[idx] = std::byte{0xA5};
    }
  }

  fd.resetRead();
  try {
    zero.verifyZero(drive_size, fd);
  } catch (...) {
  }
}

void fuzzCryptErase(FuzzedDataProvider& fdp) {
  auto& st = estoraged_fuzz::stubState();
  st.init_ret = fdp.ConsumeBool() ? 0 : -1;
  st.init_null_handle = fdp.ConsumeBool();
  st.load_ret = fdp.ConsumeBool() ? 0 : -1;
  st.max_slots = fdp.ConsumeIntegralInRange<int>(-1, 16);
  st.crypt_dir_null = fdp.ConsumeBool();
  st.format_ret = fdp.ConsumeBool() ? 0 : -1;
  st.keyslot_change_ret = fdp.ConsumeBool() ? 0 : -1;
  st.keyslot_add_ret = fdp.ConsumeBool() ? 0 : -1;
  st.activate_ret = fdp.ConsumeBool() ? 0 : -1;
  st.deactivate_ret = fdp.ConsumeBool() ? 0 : -1;

  static constexpr crypt_keyslot_info kStatuses[] = {
      CRYPT_SLOT_INVALID, CRYPT_SLOT_INACTIVE, CRYPT_SLOT_ACTIVE,
      CRYPT_SLOT_ACTIVE_LAST, CRYPT_SLOT_UNBOUND};
  for (size_t i = 0; i < st.slot_statuses.size(); ++i) {
    st.slot_statuses[i] = kStatuses[fdp.ConsumeIntegralInRange<size_t>(0, 4)];
    st.destroy_rets[i] = fdp.ConsumeBool() ? 0 : -1;
  }

  // Uses default Cryptsetup implementation wired to deterministic C stubs.
  estoraged::CryptErase cryptErase("/dev/fuzzblk");
  try {
    cryptErase.doErase();
  } catch (...) {
  }

  // Exercise the remaining Cryptsetup wrapper methods as well.
  estoraged::Cryptsetup cs;
  (void)cs.cryptFormat(nullptr, CRYPT_LUKS2, "aes", "xts-plain64", nullptr,
                       nullptr, 0, nullptr);
  (void)cs.cryptKeyslotChangeByPassphrase(nullptr, 0, 0, "a", 1, "b", 1);
  (void)cs.cryptKeyslotAddByVolumeKey(nullptr, 0, nullptr, 0, "a", 1);
  (void)cs.cryptActivateByPassphrase(nullptr, "luks", 0, "a", 1, 0);
  (void)cs.cryptDeactivate(nullptr, "luks");
  (void)cs.cryptGetDir();
}

void fuzzSanitize(FuzzedDataProvider& fdp) {
  static constexpr uint64_t kBoundarySizes[] = {
      0ULL,
      1ULL,
      0x1FFULL,
      0x200ULL,
      0x400ULL,
      0x7FFFFFFFULL,
      0x80000000ULL,
      0x80000001ULL,
      4000000000ULL,
      (uint64_t{1} << 32) * 512ULL,
      (uint64_t{1} << 32) * 512ULL + 512ULL,
      UINT64_MAX,
  };

  uint64_t drive_size = 0;
  if (fdp.ConsumeBool()) {
    drive_size = fdp.ConsumeIntegral<uint64_t>();
  } else {
    drive_size = kBoundarySizes[fdp.ConsumeIntegralInRange<size_t>(
        0, std::size(kBoundarySizes) - 1)];
  }

  int multi_ret = fdp.ConsumeIntegralInRange<int>(-1, 1);
  int single_ret = fdp.ConsumeIntegralInRange<int>(-1, 1);
  bool multi_throw = fdp.ConsumeBool();
  bool single_throw = fdp.ConsumeBool();

  auto wrapper = std::make_unique<FuzzerIoctlWrapper>(
      multi_ret, single_ret, multi_throw, single_throw);
  estoraged::Sanitize sanitize("/dev/fuzzblk", std::move(wrapper));
  try {
    sanitize.doSanitize(drive_size);
  } catch (...) {
  }

  // Also exercise IOCTLWrapperImpl + default doSanitize() via ManagedFd shim.
  if (fdp.ConsumeBool()) {
    auto& cfg = stdplus::fd::fuzzOpenConfig();
    cfg.block_size_bytes = drive_size;
    cfg.ioctl_ret = fdp.ConsumeIntegralInRange<int>(-1, 1);
    cfg.fail_open = fdp.ConsumeBool();
    cfg.fail_ioctl = fdp.ConsumeBool();

    estoraged::Sanitize defaultSanitize("/dev/fuzzblk");
    try {
      defaultSanitize.doSanitize();
    } catch (...) {
    }
  }
}

void fuzzVerifyGeometry(FuzzedDataProvider& fdp) {
  uint64_t max_geom = fdp.ConsumeIntegral<uint64_t>();
  uint64_t min_geom = fdp.ConsumeIntegral<uint64_t>();
  uint64_t bytes = fdp.ConsumeIntegral<uint64_t>();

  estoraged::VerifyDriveGeometry verify("/dev/fuzzblk");
  try {
    verify.geometryOkay(max_geom, min_geom, bytes);
  } catch (...) {
  }

  auto& cfg = stdplus::fd::fuzzOpenConfig();
  cfg.block_size_bytes = bytes;
  cfg.fail_open = fdp.ConsumeBool();
  try {
    verify.geometryOkay(max_geom, min_geom);
  } catch (...) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) {
    return 0;
  }

  stdplus::fd::fuzzOpenConfig() = {};
  estoraged_fuzz::stubState().reset();

  FuzzedDataProvider fdp(data, size);
  uint8_t action = fdp.ConsumeIntegralInRange<uint8_t>(0, 5);
  switch (action) {
    case 0:
      fuzzUtil(fdp);
      break;
    case 1:
      fuzzPattern(fdp);
      break;
    case 2:
      fuzzZero(fdp);
      break;
    case 3:
      fuzzCryptErase(fdp);
      break;
    case 4:
      fuzzSanitize(fdp);
      break;
    case 5:
      fuzzVerifyGeometry(fdp);
      break;
  }

  return 0;
}
