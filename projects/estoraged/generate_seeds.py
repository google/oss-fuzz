#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################
"""Generate deterministic seed corpora for estoraged fuzzers."""

import os
import struct
import sys
import zipfile


def write_zip(out_dir, name, seeds):
  """Write named byte payloads to a deterministic seed corpus zip."""
  zip_path = os.path.join(out_dir, f'{name}_seed_corpus.zip')
  with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
    for seed_name, payload in seeds:
      info = zipfile.ZipInfo(seed_name, date_time=(2026, 1, 1, 0, 0, 0))
      zf.writestr(info, payload)


def build_estoraged_seeds():
  """Seeds covering util, pattern, zero, cryptErase, sanitize, geometry."""
  seeds = []
  # FuzzedDataProvider consumes integrals from the tail, strings from head.
  # Action 0 (util): life_time / name / serial / findDevice.
  seeds.append((
      'util_lifetime_valid',
      b'0x07 0x04\x00PART1234\x00SN9999\x00'
      b'mmcblk0\x00MMC\x00EmmcDevice\x00U10\x00' + bytes([0x01, 0x04, 0x00]),
  ))
  seeds.append((
      'util_lifetime_edge',
      b'0x0b 0x0b\x00\x00\x00' + bytes([0x00, 0x00, 0x00, 0x00]),
  ))
  # Action 1 (pattern): match, mismatch, multi-block, overflow, error.
  seeds.append((
      'pattern_basic',
      struct.pack('<QQH', 0x6a656272, 0x6a656272, 4096) + bytes([0, 0, 1]),
  ))
  seeds.append((
      'pattern_corrupt',
      b'corrupt_data_payload' + bytes([1, 0, 2, 0x01, 0x00, 0x01]),
  ))
  # Action 2 (zero): clean zero, nonzero at 0, nonzero at >0.
  seeds.append((
      'zero_basic',
      bytes([0] * 32) + bytes([0, 0, 0, 2]),
  ))
  seeds.append((
      'zero_corrupt',
      bytes([0, 1, 2, 3, 4, 5, 6, 7]) + bytes([2, 0, 0, 2]),
  ))
  # Action 3 (cryptErase): active slots, mixed statuses, failure paths.
  seeds.append((
      'crypt_erase_active',
      bytes([2, 0, 3, 1, 1, 0, 4, 1, 0, 0, 3]),
  ))
  # Action 4 (sanitize): boundary sizes (<= 2GiB byte addr, > 2GiB sectors).
  seeds.append((
      'sanitize_small',
      struct.pack('<Q', 0x200) + bytes([0, 0, 1, 1, 0, 4]),
  ))
  seeds.append((
      'sanitize_large',
      struct.pack('<Q', 4000000000) + bytes([0, 0, 1, 1, 1, 4]),
  ))
  # Action 5 (verifyDriveGeometry): in-range, too large, too small.
  seeds.append((
      'geometry_ok',
      struct.pack('<QQQ', 1000, 100, 50000) + bytes([0, 5]),
  ))
  return seeds


def build_luks_seeds():
  """Seeds covering EStoraged LUKS format/unlock/lock/changePassword/erase."""
  seeds = []
  seeds.append((
      'luks_format_lock_unlock',
      b'luks_dev\x00/xyz/openbmc_project/inventory/board/emmc\x00'
      b'mmcblk0\x00PN01\x00SN01\x00U10\x00SSD\x00eMMC\x00'
      b'password123\x00newpass456\x00'
      + bytes([0, 1, 2, 3, 4, 5, 6, 7, 1, 1, 1, 1, 0x55, 0xaa, 0x01, 0x00]),
  ))
  seeds.append((
      'luks_erase_methods',
      b'luks_erase\x00/xyz/board/emmc\x00mmcblk0\x00'
      b'pass\x00'
      + bytes([0, 4, 1, 4, 2, 4, 3, 4, 4, 4, 5, 4, 6, 4, 7, 4]),
  ))
  seeds.append((
      'luks_bkops_and_errors',
      b'dev\x00path\x00mmc\x00'
      + bytes([0xff, 0x01, 0x00, 0x00, 0x06, 0x05, 0x07, 0x02, 0x01, 0x00]),
  ))
  return seeds


def build_config_seeds():
  """Seeds covering extractEmmcConfig and GetStorageConfiguration."""
  seeds = []
  seeds.append((
      'config_extract_emmc',
      b'mmcblk0\x00/xyz/openbmc_project/inventory/system/board/emmc\x00'
      b'EmmcDevice\x00U10\x00agora_emmc\x00'
      + bytes([1, 0, 1, 1, 0, 0, 0x1f, 0, 2]),
  ))
  seeds.append((
      'config_async_retry',
      b'/xyz/openbmc_project/inventory/emmc0\x00'
      b'xyz.openbmc_project.EntityManager\x00'
      b'EmmcDevice\x00'
      + bytes([0, 1, 1, 2, 3, 0, 1, 1, 1]),
  ))
  seeds.append((
      'config_callback_exceptions',
      b'/xyz/board/emmc\x00owner\x00'
      + bytes([2, 1, 0, 1, 2, 1, 0, 1, 2]),
  ))
  return seeds


def main():
  if len(sys.argv) != 2:
    print(f'Usage: {sys.argv[0]} <out_dir>', file=sys.stderr)
    return 1
  out_dir = sys.argv[1]
  write_zip(out_dir, 'estoraged_fuzzer', build_estoraged_seeds())
  write_zip(out_dir, 'estoraged_luks_fuzzer', build_luks_seeds())
  write_zip(out_dir, 'estoraged_config_fuzzer', build_config_seeds())
  return 0


if __name__ == '__main__':
  sys.exit(main())
