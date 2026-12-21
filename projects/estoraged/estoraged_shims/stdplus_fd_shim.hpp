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

#ifndef SHIM_STDPLUS_FD_HPP
#define SHIM_STDPLUS_FD_HPP

#include <linux/fs.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace stdplus {
namespace fd {

enum class OpenAccess {
  ReadOnly,
  WriteOnly,
  ReadWrite,
};

enum class OpenFlag {
  Append,
  Async,
  CloseOnExec,
  Create,
  Direct,
  Directory,
  DSync,
  EnsureCreate,
  LargeFile,
  NoAtime,
  NoCtty,
  NoFollow,
  NonBlock,
  Path,
  Sync,
  TmpFile,
  Trunc,
};

class OpenFlags {
 public:
  OpenAccess access;
  uint64_t flags = 0;

  OpenFlags(OpenAccess a) : access(a) {}

  OpenFlags& set(OpenFlag f) & {
    flags |= (uint64_t{1} << static_cast<unsigned>(f));
    return *this;
  }

  OpenFlags&& set(OpenFlag f) && {
    flags |= (uint64_t{1} << static_cast<unsigned>(f));
    return std::move(*this);
  }

  OpenFlags& unset(OpenFlag f) & {
    flags &= ~(uint64_t{1} << static_cast<unsigned>(f));
    return *this;
  }

  OpenFlags&& unset(OpenFlag f) && {
    flags &= ~(uint64_t{1} << static_cast<unsigned>(f));
    return std::move(*this);
  }

  bool has(OpenFlag f) const {
    return (flags & (uint64_t{1} << static_cast<unsigned>(f))) != 0;
  }
};

struct FuzzOpenConfig {
  uint64_t block_size_bytes = 4096;
  int ioctl_ret = 0;
  bool fail_direct_einval = false;
  bool fail_direct_other = false;
  bool fail_open = false;
  bool fail_ioctl = false;
  bool write_throws = false;
  bool read_throws = false;
  int raw_fd = -1;
};

inline FuzzOpenConfig& fuzzOpenConfig() {
  static FuzzOpenConfig cfg;
  return cfg;
}

class Fd {
 public:
  virtual ~Fd() = default;
  virtual std::span<const std::byte> write(std::span<const std::byte> data) = 0;
  virtual std::span<std::byte> read(std::span<std::byte> buf) = 0;
  virtual int ioctl(unsigned long request, void* data) = 0;
};

class ManagedFd : public Fd {
 public:
  ManagedFd() = default;
  explicit ManagedFd(const FuzzOpenConfig& cfg) : cfg_(cfg) {}
  ManagedFd(ManagedFd&&) = default;
  ManagedFd& operator=(ManagedFd&&) = default;

  std::span<const std::byte> write(std::span<const std::byte> data) override {
    if (cfg_.write_throws) {
      throw std::system_error(EIO, std::generic_category(), "write");
    }
    return data;
  }

  std::span<std::byte> read(std::span<std::byte> buf) override {
    if (cfg_.read_throws) {
      throw std::system_error(EIO, std::generic_category(), "read");
    }
    if (!buf.empty()) {
      std::memset(buf.data(), 0, buf.size());
    }
    return buf;
  }

  int ioctl(unsigned long request, void* data) override {
    if (cfg_.fail_ioctl) {
      throw std::system_error(ENOTTY, std::generic_category(), "ioctl");
    }
    if (request == BLKGETSIZE64 && data != nullptr) {
      *reinterpret_cast<uint64_t*>(data) = cfg_.block_size_bytes;
    }
    return cfg_.ioctl_ret;
  }

  int get() const { return cfg_.raw_fd; }

 private:
  FuzzOpenConfig cfg_;
};

inline ManagedFd open(std::string_view, OpenFlags flags) {
  const auto& cfg = fuzzOpenConfig();
  if (flags.has(OpenFlag::Direct)) {
    if (cfg.fail_direct_einval) {
      throw std::system_error(std::make_error_code(std::errc::invalid_argument),
                              "O_DIRECT not supported");
    }
    if (cfg.fail_direct_other) {
      throw std::system_error(
          std::make_error_code(std::errc::permission_denied), "open denied");
    }
  }
  if (cfg.fail_open) {
    throw std::system_error(
        std::make_error_code(std::errc::no_such_file_or_directory),
        "open failed");
  }
  return ManagedFd(cfg);
}

inline ManagedFd open(const std::string& path, OpenAccess access) {
  return open(std::string_view(path), OpenFlags(access));
}

inline ManagedFd open(const char* path, OpenAccess access) {
  return open(std::string_view(path ? path : ""), OpenFlags(access));
}

}  // namespace fd

using fd::Fd;
using fd::ManagedFd;

}  // namespace stdplus

#endif  // SHIM_STDPLUS_FD_HPP
