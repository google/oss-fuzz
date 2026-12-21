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

#include "fuzzer_stubs.hpp"

#include <libcryptsetup.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <cstddef>
#include <cstdint>

namespace estoraged_fuzz {

StubState& stubState() {
  static StubState state;
  return state;
}

}  // namespace estoraged_fuzz

extern "C" {

int crypt_init(struct crypt_device** cd, const char*) {
  auto& st = estoraged_fuzz::stubState();
  if (st.init_ret < 0) {
    if (cd != nullptr) {
      *cd = nullptr;
    }
    return st.init_ret;
  }
  if (cd != nullptr) {
    *cd = st.init_null_handle
              ? nullptr
              : reinterpret_cast<struct crypt_device*>(0x1);
  }
  return 0;
}

void crypt_free(struct crypt_device*) {}

int crypt_format(struct crypt_device*, const char*, const char*, const char*,
                 const char*, const char*, size_t, void*) {
  return estoraged_fuzz::stubState().format_ret;
}

int crypt_keyslot_change_by_passphrase(struct crypt_device*, int, int,
                                       const char*, size_t, const char*,
                                       size_t) {
  return estoraged_fuzz::stubState().keyslot_change_ret;
}

int crypt_keyslot_add_by_volume_key(struct crypt_device*, int, const char*,
                                    size_t, const char*, size_t) {
  return estoraged_fuzz::stubState().keyslot_add_ret;
}

int crypt_load(struct crypt_device*, const char*, void*) {
  return estoraged_fuzz::stubState().load_ret;
}

int crypt_activate_by_passphrase(struct crypt_device*, const char*, int,
                                 const char*, size_t, uint32_t) {
  return estoraged_fuzz::stubState().activate_ret;
}

int crypt_deactivate(struct crypt_device*, const char*) {
  return estoraged_fuzz::stubState().deactivate_ret;
}

int crypt_keyslot_destroy(struct crypt_device*, int keyslot) {
  auto& st = estoraged_fuzz::stubState();
  if (keyslot < 0) {
    return -1;
  }
  return st.destroy_rets[static_cast<size_t>(keyslot) % st.destroy_rets.size()];
}

int crypt_keyslot_max(const char*) {
  return estoraged_fuzz::stubState().max_slots;
}

crypt_keyslot_info crypt_keyslot_status(struct crypt_device*, int keyslot) {
  auto& st = estoraged_fuzz::stubState();
  if (keyslot < 0) {
    return CRYPT_SLOT_INVALID;
  }
  return st.slot_statuses[static_cast<size_t>(keyslot) %
                          st.slot_statuses.size()];
}

const char* crypt_get_dir(void) {
  auto& st = estoraged_fuzz::stubState();
  return st.crypt_dir_null ? nullptr : st.crypt_dir.c_str();
}

int RAND_bytes(unsigned char* buf, int num) {
  auto& st = estoraged_fuzz::stubState();
  if (st.rand_fail || buf == nullptr || num < 0) {
    return 0;
  }
  uint64_t x = st.rand_seed != 0 ? st.rand_seed : 0x9e3779b97f4a7c15ULL;
  for (int i = 0; i < num; ++i) {
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    buf[i] = static_cast<unsigned char>((x * 0x2545F4914F6CDD1DULL) >> 56);
  }
  st.rand_seed = x;
  return 1;
}

void OPENSSL_cleanse(void* ptr, size_t len) {
  if (ptr == nullptr || len == 0) {
    return;
  }
  volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
  while (len--) {
    *p++ = 0;
  }
}

}  // extern "C"
