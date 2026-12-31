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

#ifndef ESTORAGED_FUZZER_STUBS_HPP
#define ESTORAGED_FUZZER_STUBS_HPP

#include <libcryptsetup.h>

#include <array>
#include <cstdint>
#include <string>

namespace estoraged_fuzz {

struct StubState {
  int init_ret = 0;
  bool init_null_handle = false;
  int format_ret = 0;
  int keyslot_change_ret = 0;
  int keyslot_add_ret = 0;
  int load_ret = 0;
  int activate_ret = 0;
  int deactivate_ret = 0;
  int max_slots = 8;
  std::array<int, 16> destroy_rets{};
  std::array<crypt_keyslot_info, 16> slot_statuses{};
  std::string crypt_dir = "/tmp";
  bool crypt_dir_null = false;

  bool rand_fail = false;
  uint64_t rand_seed = 0x123456789abcdef0ULL;

  void reset() {
    init_ret = 0;
    init_null_handle = false;
    format_ret = 0;
    keyslot_change_ret = 0;
    keyslot_add_ret = 0;
    load_ret = 0;
    activate_ret = 0;
    deactivate_ret = 0;
    max_slots = 8;
    destroy_rets.fill(0);
    slot_statuses.fill(CRYPT_SLOT_ACTIVE);
    crypt_dir = "/tmp";
    crypt_dir_null = false;
    rand_fail = false;
    rand_seed = 0x123456789abcdef0ULL;
  }
};

StubState& stubState();

}  // namespace estoraged_fuzz

#endif  // ESTORAGED_FUZZER_STUBS_HPP
