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

#include <boost/asio/io_context.hpp>
#include <boost/container/flat_map.hpp>
#include <boost/system/error_code.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "fuzzer_common.hpp"
#include "getConfig.hpp"
#include "util.hpp"

namespace {

using GetSubTreeType = std::vector<
    std::pair<std::string,
              std::vector<std::pair<std::string, std::vector<std::string>>>>>;

void fuzzExtractEmmcConfig(FuzzedDataProvider& fdp,
                           const std::filesystem::path& searchDir) {
  sdbusplus::message_t msg;
  msg.method_error = fdp.ConsumeIntegralInRange<int>(0, 4) == 0;
  bool throw_on_read = fdp.ConsumeIntegralInRange<int>(0, 4) == 0;

  std::string obj_path = fdp.ConsumeRandomLengthString(64);
  boost::container::flat_map<std::string, estoraged::StorageData> interfaces;
  size_t num_ifaces = fdp.ConsumeIntegralInRange<size_t>(0, 4);
  for (size_t i = 0; i < num_ifaces && fdp.remaining_bytes() > 0; ++i) {
    std::string iface_name =
        fdp.ConsumeBool() ? std::string(estoraged::emmcConfigInterface)
                          : fdp.ConsumeRandomLengthString(48);
    interfaces.emplace(std::move(iface_name),
                       estoraged_fuzz::consumeStorageData(fdp));
  }

  msg.read_pair_hook = [throw_on_read, obj_path = std::move(obj_path),
                        interfaces = std::move(interfaces)](void* a,
                                                            void* b) mutable {
    if (throw_on_read) {
      throw std::runtime_error("fuzz malformed InterfacesAdded");
    }
    *static_cast<estoraged::object_path*>(a) = estoraged::object_path(obj_path);
    *static_cast<
        boost::container::flat_map<std::string, estoraged::StorageData>*>(b) =
        std::move(interfaces);
  };

  auto extracted = estoraged::extractEmmcConfig(msg);
  if (extracted && !searchDir.empty()) {
    (void)estoraged::util::findDevice(extracted->second, searchDir);
  }
}

GetSubTreeType consumeSubTree(FuzzedDataProvider& fdp) {
  GetSubTreeType result;
  size_t num_objs = fdp.ConsumeIntegralInRange<size_t>(0, 4);
  for (size_t i = 0; i < num_objs && fdp.remaining_bytes() > 0; ++i) {
    std::string obj_path = fdp.ConsumeRandomLengthString(48);
    if (obj_path.empty()) {
      obj_path = "/xyz/openbmc_project/inventory/emmc" + std::to_string(i);
    }
    std::vector<std::pair<std::string, std::vector<std::string>>> owners;
    size_t num_owners = fdp.ConsumeIntegralInRange<size_t>(0, 2);
    for (size_t j = 0; j < num_owners && fdp.remaining_bytes() > 0; ++j) {
      std::string owner = fdp.ConsumeRandomLengthString(32);
      std::vector<std::string> ifaces;
      size_t num_ifaces = fdp.ConsumeIntegralInRange<size_t>(0, 3);
      for (size_t k = 0; k < num_ifaces && fdp.remaining_bytes() > 0; ++k) {
        ifaces.push_back(fdp.ConsumeBool()
                             ? std::string(estoraged::emmcConfigInterface)
                             : fdp.ConsumeRandomLengthString(40));
      }
      owners.emplace_back(std::move(owner), std::move(ifaces));
    }
    result.emplace_back(std::move(obj_path), std::move(owners));
  }
  return result;
}

void fuzzGetStorageConfiguration(FuzzedDataProvider& fdp,
                                 const std::filesystem::path& searchDir) {
  boost::asio::io_context io;
  auto conn = std::make_shared<sdbusplus::asio::connection>(io);

  // Pre-build bounded response queues so async callbacks always terminate.
  struct SubTreeResp {
    bool fail = false;
    GetSubTreeType data;
  };
  struct GetAllResp {
    bool fail = false;
    estoraged::StorageData data;
  };

  size_t num_sub = fdp.ConsumeIntegralInRange<size_t>(1, 4);
  std::vector<SubTreeResp> sub_resps;
  sub_resps.reserve(num_sub);
  for (size_t i = 0; i < num_sub; ++i) {
    SubTreeResp r;
    r.fail = fdp.ConsumeBool();
    if (!r.fail) {
      r.data = consumeSubTree(fdp);
    }
    sub_resps.push_back(std::move(r));
  }

  size_t num_all = fdp.ConsumeIntegralInRange<size_t>(1, 5);
  std::vector<GetAllResp> all_resps;
  all_resps.reserve(num_all);
  for (size_t i = 0; i < num_all; ++i) {
    GetAllResp r;
    r.fail = fdp.ConsumeBool();
    if (!r.fail) {
      r.data = estoraged_fuzz::consumeStorageData(fdp);
    }
    all_resps.push_back(std::move(r));
  }

  size_t sub_idx = 0;
  size_t all_idx = 0;
  conn->method_call_hook = [&](const std::string&, const std::string&,
                               const std::string&, const std::string& method,
                               boost::system::error_code& ec, void* payload) {
    if (method == "GetSubTree") {
      if (sub_idx < sub_resps.size()) {
        auto& r = sub_resps[sub_idx++];
        if (r.fail) {
          ec = boost::system::errc::make_error_code(
              boost::system::errc::io_error);
        } else {
          *static_cast<GetSubTreeType*>(payload) = r.data;
        }
      } else {
        ec =
            boost::system::errc::make_error_code(boost::system::errc::io_error);
      }
    } else if (method == "GetAll") {
      if (all_idx < all_resps.size()) {
        auto& r = all_resps[all_idx++];
        if (r.fail) {
          ec = boost::system::errc::make_error_code(
              boost::system::errc::io_error);
        } else {
          *static_cast<estoraged::StorageData*>(payload) = r.data;
        }
      } else {
        ec =
            boost::system::errc::make_error_code(boost::system::errc::io_error);
      }
    }
  };

  estoraged::MapperConfig cfg;
  cfg.retryInterval = std::chrono::milliseconds(0);
  cfg.maxRetries = fdp.ConsumeIntegralInRange<size_t>(0, 3);

  uint8_t known_mode = fdp.ConsumeIntegralInRange<uint8_t>(0, 3);
  std::set<std::string> known_paths;
  if (known_mode == 1) {
    known_paths.insert(fdp.ConsumeRandomLengthString(48));
  }
  size_t known_checks = 0;
  estoraged::GetStorageConfiguration::PathKnownCallback known_cb = nullptr;
  if (known_mode == 1) {
    known_cb = [&known_paths](const std::string& p) {
      return known_paths.count(p) != 0;
    };
  } else if (known_mode == 2) {
    // Flip to known after initial check to cover in-flight deduplication.
    known_cb = [&known_checks](const std::string&) {
      return (++known_checks) >= 2;
    };
  } else if (known_mode == 3) {
    known_cb = [](const std::string&) { return true; };
  }

  uint8_t cb_mode = fdp.ConsumeIntegralInRange<uint8_t>(0, 2);
  bool direct_get_info = fdp.ConsumeBool();
  std::string direct_path = fdp.ConsumeRandomLengthString(32);
  std::string direct_owner = fdp.ConsumeRandomLengthString(32);

  {
    auto getter = std::make_shared<estoraged::GetStorageConfiguration>(
        conn,
        [cb_mode, &searchDir](estoraged::ManagedStorageType& resp) {
          if (cb_mode == 1) {
            throw std::runtime_error("fuzz std::exception");
          }
          if (cb_mode == 2) {
            throw 42;
          }
          if (!searchDir.empty()) {
            for (const auto& [path, data] : resp) {
              (void)path;
              (void)estoraged::util::findDevice(data, searchDir);
            }
          }
        },
        std::move(known_cb), cfg);

    if (direct_get_info) {
      getter->getStorageInfo(direct_path, direct_owner);
    } else {
      getter->getConfiguration();
    }
  }

  io.run();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) {
    return 0;
  }

  FuzzedDataProvider fdp(data, size);
  uint8_t mode = fdp.ConsumeIntegralInRange<uint8_t>(0, 2);

  std::filesystem::path searchDir;
  const auto& base = estoraged_fuzz::scratchDir();
  if (!base.empty() && fdp.ConsumeBool()) {
    searchDir = base / "cfg_sysblock";
    estoraged_fuzz::populateSearchDir(searchDir, fdp);
  }

  if (mode == 0 || mode == 2) {
    fuzzExtractEmmcConfig(fdp, searchDir);
  }
  if (mode == 1 || mode == 2) {
    fuzzGetStorageConfiguration(fdp, searchDir);
  }

  return 0;
}
