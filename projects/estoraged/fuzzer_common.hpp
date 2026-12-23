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

#ifndef ESTORAGED_FUZZER_COMMON_HPP
#define ESTORAGED_FUZZER_COMMON_HPP

#include <fuzzer/FuzzedDataProvider.h>
#include <unistd.h>

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

#include "getConfig.hpp"

namespace estoraged_fuzz {

// Per-process temporary scratch directory removed automatically at exit.
class FuzzScratchDir {
 public:
  FuzzScratchDir() {
    std::string tmpl = "/tmp/estoraged_fuzz_XXXXXX";
    if (mkdtemp(tmpl.data()) != nullptr) {
      dir_ = tmpl;
    }
  }

  ~FuzzScratchDir() {
    if (!dir_.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(dir_, ec);
    }
  }

  FuzzScratchDir(const FuzzScratchDir&) = delete;
  FuzzScratchDir& operator=(const FuzzScratchDir&) = delete;

  const std::filesystem::path& path() const { return dir_; }
  bool valid() const { return !dir_.empty(); }

 private:
  std::filesystem::path dir_;
};

inline const std::filesystem::path& scratchDir() {
  static FuzzScratchDir instance;
  return instance.path();
}

inline std::string sanitizeName(const std::string& raw,
                                const std::string& fallback) {
  std::string out;
  out.reserve(raw.size());
  for (unsigned char c : raw) {
    if (std::isalnum(c) || c == '_' || c == '-') {
      out.push_back(static_cast<char>(c));
      if (out.size() >= 24) {
        break;
      }
    }
  }
  return out.empty() ? fallback : out;
}

inline void writeFileBytes(const std::filesystem::path& p,
                           const std::string& content) {
  std::ofstream out(p, std::ios::out | std::ios::binary | std::ios::trunc);
  if (out) {
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
  }
}

inline estoraged::BasicVariantType consumeVariant(FuzzedDataProvider& fdp) {
  uint8_t kind = fdp.ConsumeIntegralInRange<uint8_t>(0, 10);
  switch (kind) {
    case 0: {
      size_t n = fdp.ConsumeIntegralInRange<size_t>(0, 3);
      std::vector<std::string> vec;
      vec.reserve(n);
      for (size_t i = 0; i < n; ++i) {
        vec.push_back(fdp.ConsumeRandomLengthString(24));
      }
      return vec;
    }
    case 1:
      return fdp.ConsumeRandomLengthString(32);
    case 2:
      return fdp.ConsumeIntegral<int64_t>();
    case 3:
      return fdp.ConsumeIntegral<uint64_t>();
    case 4:
      return fdp.ConsumeFloatingPoint<double>();
    case 5:
      return fdp.ConsumeIntegral<int32_t>();
    case 6:
      return fdp.ConsumeIntegral<uint32_t>();
    case 7:
      return fdp.ConsumeIntegral<int16_t>();
    case 8:
      return fdp.ConsumeIntegral<uint16_t>();
    case 9:
      return fdp.ConsumeIntegral<uint8_t>();
    default:
      return fdp.ConsumeBool();
  }
}

inline estoraged::StorageData consumeStorageData(FuzzedDataProvider& fdp) {
  estoraged::StorageData data;
  uint8_t flags = fdp.ConsumeIntegral<uint8_t>();

  if (flags & 0x01) {
    uint8_t type_mode = fdp.ConsumeIntegralInRange<uint8_t>(0, 3);
    if (type_mode == 0) {
      data.emplace("Type", estoraged::BasicVariantType(std::string("EmmcDevice")));
    } else if (type_mode == 1) {
      data.emplace("Type", estoraged::BasicVariantType(
                               fdp.ConsumeRandomLengthString(24)));
    } else if (type_mode == 2) {
      data.emplace("Type", estoraged::BasicVariantType(fdp.ConsumeIntegral<uint64_t>()));
    } else {
      data.emplace("Type", consumeVariant(fdp));
    }
  }

  if (flags & 0x02) {
    if (fdp.ConsumeBool()) {
      data.emplace("LocationCode",
                   estoraged::BasicVariantType(fdp.ConsumeRandomLengthString(24)));
    } else {
      data.emplace("LocationCode", consumeVariant(fdp));
    }
  }

  if (flags & 0x04) {
    if (fdp.ConsumeBool()) {
      data.emplace("EraseMaxGeometry",
                   estoraged::BasicVariantType(fdp.ConsumeIntegral<uint64_t>()));
    } else {
      data.emplace("EraseMaxGeometry", consumeVariant(fdp));
    }
  }

  if (flags & 0x08) {
    if (fdp.ConsumeBool()) {
      data.emplace("EraseMinGeometry",
                   estoraged::BasicVariantType(fdp.ConsumeIntegral<uint64_t>()));
    } else {
      data.emplace("EraseMinGeometry", consumeVariant(fdp));
    }
  }

  if (flags & 0x10) {
    data.emplace("Name",
                 estoraged::BasicVariantType(fdp.ConsumeRandomLengthString(24)));
  }

  size_t extra = fdp.ConsumeIntegralInRange<size_t>(0, 3);
  for (size_t i = 0; i < extra && fdp.remaining_bytes() > 0; ++i) {
    std::string key = fdp.ConsumeRandomLengthString(20);
    data.emplace(std::move(key), consumeVariant(fdp));
  }
  return data;
}

inline void populateSearchDir(const std::filesystem::path& searchDir,
                              FuzzedDataProvider& fdp) {
  std::error_code ec;
  std::filesystem::remove_all(searchDir, ec);
  std::filesystem::create_directories(searchDir, ec);

  size_t num_devs = fdp.ConsumeIntegralInRange<size_t>(0, 4);
  for (size_t i = 0; i < num_devs && fdp.remaining_bytes() > 0; ++i) {
    std::string name =
        sanitizeName(fdp.ConsumeRandomLengthString(16), "dev" + std::to_string(i));
    std::filesystem::path devDir = searchDir / name / "device";
    std::filesystem::create_directories(devDir, ec);

    uint8_t type_choice = fdp.ConsumeIntegralInRange<uint8_t>(0, 4);
    if (type_choice == 0) {
      // Leave device/type missing.
      continue;
    }
    std::string type_val;
    if (type_choice == 1) {
      type_val = "MMC\n";
    } else if (type_choice == 2) {
      type_val = "SD\n";
    } else if (type_choice == 3) {
      type_val = "SSD\n";
    } else {
      type_val = fdp.ConsumeRandomLengthString(24);
    }
    writeFileBytes(devDir / "type", type_val);
  }
}

}  // namespace estoraged_fuzz

#endif  // ESTORAGED_FUZZER_COMMON_HPP
