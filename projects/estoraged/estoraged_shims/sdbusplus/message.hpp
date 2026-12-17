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

#ifndef SHIM_SDBUSPLUS_MESSAGE_HPP
#define SHIM_SDBUSPLUS_MESSAGE_HPP

#include <functional>
#include <stdexcept>
#include <string>
#include <utility>

namespace sdbusplus {
namespace message {

struct object_path {
  std::string str;

  object_path() = default;
  object_path(std::string s) : str(std::move(s)) {}
  object_path(const char* s) : str(s ? s : "") {}

  bool operator<(const object_path& other) const { return str < other.str; }
  bool operator==(const object_path& other) const { return str == other.str; }
  operator std::string() const { return str; }
};

class message {
 public:
  bool method_error = false;
  std::string path_str;
  std::function<void(void*, void*)> read_pair_hook;

  bool is_method_error() const { return method_error; }

  const char* get_path() const {
    return path_str.empty() ? nullptr : path_str.c_str();
  }

  template <typename T1, typename T2>
  void read(T1& first, T2& second) {
    if (!read_pair_hook) {
      throw std::runtime_error("sdbusplus shim: empty message");
    }
    read_pair_hook(&first, &second);
  }

  template <typename T1>
  void read(T1&) {}
};

}  // namespace message

using message::object_path;
using message_t = message::message;

}  // namespace sdbusplus

#endif  // SHIM_SDBUSPLUS_MESSAGE_HPP
