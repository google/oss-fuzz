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
"""Generate deterministic seed corpora for phosphor-host-ipmid fuzz targets."""

import json
import os
import sys
import zipfile


def write_zip(zip_path: str, seeds: dict[str, bytes]) -> None:
  with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for name, payload in sorted(seeds.items()):
      info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
      zf.writestr(info, payload)


def build_payload_seeds() -> dict[str, bytes]:
  seeds: dict[str, bytes] = {}
  for sel in range(20):
    seeds[f"sel_{sel:02d}_short"] = bytes([sel, 0x05, 0x41, 0x42, 0x43, 0x44, 0x45])
    seeds[f"sel_{sel:02d}_medium"] = bytes([sel]) + bytes(range(32))
  return seeds


def build_serialbridge_seeds() -> dict[str, bytes]:
  return {
      # Mode 0: multi-chunk valid packet with escaped bytes and handshake.
      "mode0_valid_escaped": bytes([
          0x00, 0xA0, 0x20, 0x18, 0xC8, 0x81, 0x04, 0x01, 0xAA, 0xB0,
          0xAA, 0xB5, 0xAA, 0xB6, 0xAA, 0xBA, 0xAA, 0x3B, 0x7A, 0xA5,
      ]),
      "mode0_verbose_handshake": bytes([
          0x80, 0xA0, 0x11, 0x22, 0xA6, 0x20, 0x18, 0xC8, 0x81, 0x04, 0x01,
          0x7A, 0xA5,
      ]),
      "mode0_bad_escape": bytes([0x00, 0xA0, 0xAA, 0xFF, 0xA0, 0x01, 0xA5]),
      # Mode 1: round-trip escape/unescape with all special chars.
      "mode1_special_chars": bytes([0x01, 0xA0, 0xA5, 0xA6, 0xAA, 0x1B, 0x42]),
      # Mode 2/3: SerialChannel::read() with valid, bad csum1, bad csum2 + verbose.
      "mode2_valid_read_verbose": bytes([0x82, 0x20, 0x18, 0x81, 0x04, 0x01, 0x02, 0x03]),
      "mode2_bad_csum1": bytes([0x0A, 0x20, 0x18, 0x81, 0x04, 0x01, 0x02, 0x03]),
      "mode2_bad_csum2": bytes([0x12, 0x20, 0x18, 0x81, 0x04, 0x01, 0x02, 0x03]),
      # Mode 4: SerialChannel::read() with raw/short bytes.
      "mode4_short_pkt": bytes([0x04, 0xA0, 0x01, 0x02, 0xA5]),
      # Mode 6/7: SerialChannel::write() reply encoding + method-error handling.
      "mode6_write_reply_verbose": bytes([
          0x86, 0x20, 0x81, 0x01, 0x07, 0x00, 0x01, 0x00, 0xA0, 0xA5, 0xAA, 0x1B,
      ]),
      "mode7_write_method_error": bytes([
          0x07, 0x20, 0x81, 0x01, 0x07, 0x00, 0x01, 0xC1, 0x42,
      ]),
  }


def build_entity_map_seeds() -> dict[str, bytes]:
  valid_array = json.dumps([
      {
          "id": 1,
          "containerEntityId": 7,
          "containerEntityInstance": 1,
          "isList": False,
          "isLinked": True,
          "entities": [
              {"id": 3, "instance": 1},
              {"id": 3, "instance": 2},
              {"id": 10, "instance": 1},
              {"id": 10, "instance": 2},
          ],
      }
  ]).encode()
  bad_entities_len = json.dumps([
      {
          "id": 2,
          "containerEntityId": 7,
          "containerEntityInstance": 1,
          "isList": True,
          "isLinked": False,
          "entities": [{"id": 1, "instance": 1}],
      }
  ]).encode()
  non_array = b'{"id":1}'
  return {
      "entity_valid": bytes([0]) + valid_array,
      "entity_bad_len": bytes([0]) + bad_entities_len,
      "entity_non_array": bytes([0]) + non_array,
      "sys_info_ops": bytes([
          3,
          0, 1, 5, ord("h"), ord("o"), ord("s"), ord("t"), ord("0"),
          1, 1,
          2, 1, 2,
          3, 1,
          1, 9,
          3, 9,
      ]),
  }


def build_cipher_mgmt_seeds() -> dict[str, bytes]:
  # Layout: [flags, chMaskLo, chMaskHi, <priv selectors...>, <ops...>]
  priv_sels = bytes([0, 1, 2, 3, 4, 5, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4])
  set_valid_op = bytes([1, 0]) + bytes([0, 1, 2, 3, 4, 5] + [4] * 10)
  get_valid_op = bytes([0, 0])
  set_bad_ch_op = bytes([1, 0xFF]) + bytes([4] * 16)
  set_bad_priv_op = bytes([1, 0]) + bytes([15] * 16)
  get_bad_ch_op = bytes([0, 0xFF])
  invalid_str_sels = bytes([0xFF, 4]) + b"nope" + bytes([4] * 15)
  return {
      "cipher_missing_default": bytes([0x00, 0x01, 0x00]) + get_valid_op + set_valid_op,
      "cipher_null_default": bytes([0x0D, 0x01, 0x00]) + set_valid_op + get_valid_op,
      "cipher_valid_set_reload": bytes([0x12, 0x01, 0x00]) + priv_sels + set_valid_op + get_valid_op,
      "cipher_with_override": (
          bytes([0x1A, 0x01, 0x00]) + priv_sels + priv_sels + set_valid_op + get_valid_op
      ),
      "cipher_invalid_ops": (
          bytes([0x02, 0x01, 0x00]) + invalid_str_sels + set_bad_ch_op + set_bad_priv_op + get_bad_ch_op
      ),
  }


def main() -> int:
  if len(sys.argv) != 2:
    print(f"Usage: {sys.argv[0]} <out_dir>")
    return 1
  out_dir = sys.argv[1]
  write_zip(
      os.path.join(out_dir, "fuzz_payload_unpack_seed_corpus.zip"),
      build_payload_seeds(),
  )
  write_zip(
      os.path.join(out_dir, "fuzz_serialbridge_seed_corpus.zip"),
      build_serialbridge_seeds(),
  )
  write_zip(
      os.path.join(out_dir, "fuzz_entity_map_seed_corpus.zip"),
      build_entity_map_seeds(),
  )
  write_zip(
      os.path.join(out_dir, "fuzz_cipher_mgmt_seed_corpus.zip"),
      build_cipher_mgmt_seeds(),
  )
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
