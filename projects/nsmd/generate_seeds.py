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
"""Generates deterministic NSM protocol seed corpora for nsmd fuzzers."""

import glob
import hashlib
import os
import struct
import sys
import zipfile

MODULE_SPECS = {
    'nsm_base_fuzzer': (0, 7),
    'nsm_debug_token_fuzzer': (4, 7),
    'nsm_device_capability_discovery_fuzzer': (0, 11),
    'nsm_device_configuration_fuzzer': (5, 41),
    'nsm_diagnostics_fuzzer': (4, 33),
    'nsm_firmware_utils_fuzzer': (6, 49),
    'nsm_network_ports_fuzzer': (1, 54),
    'nsm_pci_links_fuzzer': (2, 31),
    'nsm_platform_environmental_fuzzer': (3, 125),
    'nsm_powersmoothing_v2_fuzzer': (3, 28),
}


def make_hdr(flags: int, ocp_ver: int, msg_type: int) -> bytes:
  ocp_byte = (8 << 4) | (ocp_ver & 0x0F)
  return struct.pack('>HBBB', 0x10DE, flags, ocp_byte, msg_type)


def write_zip(path: str, seeds: list[bytes]) -> None:
  with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
    for idx, data in enumerate(seeds):
      digest = hashlib.sha1(data).hexdigest()[:12]
      info = zipfile.ZipInfo(f'seed_{idx:04d}_{digest}.bin')
      info.date_time = (2026, 1, 1, 0, 0, 0)
      info.compress_type = zipfile.ZIP_DEFLATED
      info.external_attr = 0o644 << 16
      zf.writestr(info, data)


def build_common_seeds() -> list[bytes]:
  seeds = []
  # Request (0x80), Response (0x00), Event (0xC0), Event Ack (0x40) in V1 & V2
  for flags in (0x00, 0x40, 0x80, 0xC0):
    for ver in (9, 10):
      for mtype in (0, 1, 4, 5, 6):
        hdr = make_hdr(flags, ver, mtype)
        seeds.append(hdr + b'\x00\x00')
        seeds.append(hdr + b'\x00\x00\x01\x00\x00')
        seeds.append(hdr + b'\x00\x00\x04\x00' + b'\x00' * 4)
        seeds.append(hdr + b'\x00\x00\x08\x00' + b'\x00' * 8)
        seeds.append(hdr + b'\x00\x00\x10\x00' + b'\x00' * 16)
        seeds.append(hdr + b'\x01\x00\x00\x00')
  req_v2 = make_hdr(0x80, 10, 5)
  for _, tail in (
      (0, struct.pack('<HI', 0, 1)),
      (1, struct.pack('<HBBBB', 1, 1, 2, 3, 0)),
      (2, struct.pack('<HBBBB', 2, 1, 0, 0, 1)),
      (3, struct.pack('<HH', 3, 0)),
  ):
    payload = struct.pack('<H', 4) + tail
    cmd_hdr = struct.pack('<BBHH', 0x05, 0, len(payload), 0)
    seeds.append(req_v2 + cmd_hdr + payload)
  gpio_payload = struct.pack('<HH', 5, 0)
  seeds.append(req_v2 + struct.pack('<BBHH', 0x05, 0, len(gpio_payload), 0) +
               gpio_payload)
  return seeds


def build_ei_resp_seeds() -> list[bytes]:
  seeds = []
  resp_v1 = make_hdr(0x00, 9, 5)
  for ei_type, subtype, fault in (
      (4, 0, struct.pack('<HI', 0, 1)),
      (4, 1, struct.pack('<HBBBB', 1, 1, 2, 3, 0)),
      (4, 2, struct.pack('<HBBBB', 2, 1, 0, 0, 1)),
      (4, 3, struct.pack('<HH', 3, 0)),
      (5, 0, struct.pack('<H', 0)),
  ):
    prefix = struct.pack('<HH', ei_type, subtype)
    body = struct.pack('<BBHHH', 0x04, 0, 2 + len(fault), 0, ei_type) + fault
    seeds.append(prefix + resp_v1 + body)
  return seeds


def build_module_seeds(mtype: int, count: int) -> list[bytes]:
  seeds = []
  req_v1 = make_hdr(0x80, 9, mtype)
  req_v2 = make_hdr(0x80, 10, mtype)
  resp_v1 = make_hdr(0x00, 9, mtype)
  resp_v2 = make_hdr(0x00, 10, mtype)
  evt_v1 = make_hdr(0xC0, 9, mtype)

  frames = [
      req_v1 + struct.pack('<BB', 0x01, 4) + b'\x00' * 256,
      req_v1 + struct.pack('<BB', 0x01, 8) + b'\x00' * 256,
      req_v1 + struct.pack('<BB', 0x01, 16) + b'\x00' * 256,
      req_v2 + struct.pack('<BBHH', 0x01, 0, 4, 0) + b'\x00' * 256,
      req_v2 + struct.pack('<BBHH', 0x01, 0, 8, 0) + b'\x00' * 256,
      req_v2 + struct.pack('<BBHH', 0x01, 0, 16, 0) + b'\x00' * 256,
      resp_v1 + struct.pack('<BBH', 0x01, 0, 4) + b'\x00' * 256,
      resp_v1 + struct.pack('<BBH', 0x01, 0, 8) + b'\x00' * 256,
      resp_v1 + struct.pack('<BBH', 0x01, 0, 16) + b'\x00' * 256,
      resp_v1 + struct.pack('<BBH', 0x01, 0, 32) + b'\x00' * 256,
      resp_v1 + struct.pack('<BBH', 0x01, 1, 0) + b'\x00' * 32,
      resp_v2 + struct.pack('<BBHHH', 0x01, 0, 8, 0, 0) + b'\x00' * 256,
      evt_v1 + struct.pack('<BBBHB', 0, 1, 0, 0, 8) + b'\x00' * 256,
      b'\x00' * 256,
  ]
  for sel in range(count):
    sel_byte = bytes([sel & 0xFF])
    for fr in frames:
      seeds.append(sel_byte + fr)
  return seeds


def make_fpga_word_rec(seq: int, opcode: int = 0x01, flags: int = 0x14,
                       data: int = 0x01) -> bytes:
  # IBC2 word completion: result=SUCCESS(2), flags, owner=NSM(2), opcode
  return struct.pack('<4sBBBBQIIII', b'IBC2', 2, flags, 2, opcode, 1, 1, 1,
                     seq, data)


def build_fpga_seeds() -> list[bytes]:
  seeds = []
  # sizeof(struct nsm_fpga_identity) == 24 on 64-bit (4-byte tail padding)
  ident = struct.pack('<QIIII', 1, 1, 1, 1, 0)
  # Mode 0: 32-byte IBC2 control, word, authority, byte & xfer completions
  ctrl_rec = struct.pack('<4sBBBBQIIII', b'IBC2', 0x11, 0, 2, 1, 1, 1, 1, 1, 0)
  word_rec = make_fpga_word_rec(1, opcode=0x01, flags=0x14, data=0x12345678)
  auth_rec = struct.pack('<4sBBBBQIIQ', b'IBC2', 1, 0x23, 0, 0, 1, 0, 0, 0)
  byte_rec = make_fpga_word_rec(1, opcode=0x20, flags=0x54, data=0x42)
  xfer_rec = make_fpga_word_rec(1, opcode=0x49, flags=0x54, data=0x11223344)
  for rec, op, arg in (
      (ctrl_rec, 0x11, 0),
      (word_rec, 0x01, 0),
      (auth_rec, 0x10, 0),
      (byte_rec, 0x20, 0x000D0010),
      (xfer_rec, 0x49, 0x00000010),
  ):
    tail = ident + struct.pack('<BBBIQQ', op, 3, 0x0F, arg, 0, 2)
    seeds.append(b'\x00' + rec + tail)

  # Mode 1: LP30 map/rule/table lookups and numeric/state/identity decoding
  for p_idx in range(6):
    for r_idx in (0, 1, 2, 5, 10, 14):
      hdr = struct.pack('<BBBB I', 1, p_idx, r_idx, 3, 1)
      seeds.append(hdr + b'LP30\x00' + b'\x01\x00\x00\x00' * 8)

  # Mode 2: stateful nsm_fpga_run execution across LP30 rules, groups & controls
  replies = b''.join(
      b'\x00' + (b'\x00' + make_fpga_word_rec(seq, opcode=0x01, flags=0x14))
      for seq in range(1, 9)
  )
  health_replies = (
      b'\x00' + b'\x00' + make_fpga_word_rec(1, opcode=0x01, flags=0x14,
                                             data=0x31544C48)
      + replies
  )
  for job in range(6):
    for p_idx in range(6):
      seeds.append(struct.pack('<BBBBI', 2, job, p_idx, 0, 0) + replies)
      seeds.append(struct.pack('<BBBBI', 2, job, p_idx, 1, 0) + b'\x00' +
                   auth_rec + replies)
  seeds.append(struct.pack('<BBBBI', 2, 5, 5, 0, 0) + health_replies)
  return seeds


def make_agg_sample(tag: int, data: bytes, valid: int = 1) -> bytes:
  # struct nsm_aggregate_resp_sample: tag, valid:1|length:3|rsvd:3|len_enc:1
  pow2 = {1: 0, 2: 1, 4: 2, 8: 3, 16: 4, 32: 5, 64: 6}[len(data)]
  flags = (valid & 1) | ((pow2 & 7) << 1)
  return struct.pack('<BB', tag, flags) + data


def make_paginated_tag(tag: int, data: bytes, exact: bool = False,
                       valid: int = 1) -> bytes:
  # struct nsm_paginated_aggregate_tag: tag, valid:1|length:6|byte_length:1
  if exact:
    length_field = len(data) & 0x3F
    b_bit = 1
  else:
    length_field = {1: 0, 2: 1, 4: 2, 8: 3, 16: 4, 32: 5, 64: 6}[len(data)]
    b_bit = 0
  flags = (valid & 1) | ((length_field & 0x3F) << 1) | (b_bit << 7)
  return struct.pack('<BB', tag, flags) + data


def build_extra_module_seeds() -> dict[str, list[bytes]]:
  extra: dict[str, list[bytes]] = {}

  # Power smoothing v2: aggregate responses with all sample tags + direct cases
  ps_seeds = []
  resp_v1_env = make_hdr(0x00, 9, 3)
  feat_samples = b''.join([
      make_agg_sample(0, struct.pack('<I', 0x1F)),
      make_agg_sample(1, struct.pack('<I', 500000)),
      make_agg_sample(2, struct.pack('<I', 250000)),
      make_agg_sample(3, struct.pack('<H', 8000)),
      make_agg_sample(4, struct.pack('<H', 1000)),
      make_agg_sample(5, struct.pack('<I', 4)),
      make_agg_sample(6, struct.pack('<I', 100)),
      make_agg_sample(7, struct.pack('<I', 200)),
  ])
  ps_seeds.append(bytes([1]) + resp_v1_env + struct.pack('<BBH', 0x60, 0, 8) +
                  feat_samples)
  cur_samples = b''.join([
      make_agg_sample(0, struct.pack('<B', 1)),
      make_agg_sample(1, struct.pack('<H', 0x00FF)),
      make_agg_sample(2, struct.pack('<H', 3000)),
      make_agg_sample(3, struct.pack('<I', 1000)),
      make_agg_sample(4, struct.pack('<I', 2000)),
      make_agg_sample(5, struct.pack('<I', 3000)),
      make_agg_sample(6, struct.pack('<I', 4000)),
      make_agg_sample(7, struct.pack('<B', 2)),
      make_agg_sample(8, struct.pack('<B', 3)),
      make_agg_sample(9, struct.pack('<I', 500)),
  ])
  ps_seeds.append(bytes([3]) + resp_v1_env + struct.pack('<BBH', 0x62, 0, 10) +
                  cur_samples)
  preset_samples = b''.join([
      make_agg_sample(0, struct.pack('<H', 3000)),
      make_agg_sample(1, struct.pack('<I', 1000)),
      make_agg_sample(2, struct.pack('<I', 2000)),
      make_agg_sample(3, struct.pack('<I', 3000)),
      make_agg_sample(4, struct.pack('<I', 4000)),
      make_agg_sample(5, struct.pack('<B', 2)),
      make_agg_sample(6, struct.pack('<B', 3)),
      make_agg_sample(7, struct.pack('<I', 500)),
  ])
  for case_id, cmd in ((5, 0x63), (7, 0x61)):
    ps_seeds.append(bytes([case_id]) + resp_v1_env +
                    struct.pack('<BBH', cmd, 0, 8) + preset_samples)
  for case_id in range(8, 28):
    for sample_len in (1, 2, 3, 4, 8):
      ps_seeds.append(bytes([case_id]) + bytes(range(1, sample_len + 1)))
  extra['nsm_powersmoothing_v2_fuzzer'] = ps_seeds

  # Firmware utils: ISSU paginated aggregate tags, subcomponent info & event
  fw_seeds = []
  req_v1_fw = make_hdr(0x80, 9, 6)
  resp_v1_fw = make_hdr(0x00, 9, 6)
  evt_v1_fw = make_hdr(0xC0, 9, 6)
  group_compact = b''.join([
      make_paginated_tag(2, struct.pack('<H', 0x0010)),
      make_paginated_tag(3, struct.pack('<B', 0)),
      make_paginated_tag(4, struct.pack('<B', 1)),
      make_paginated_tag(5, struct.pack('<B', 2)),
      make_paginated_tag(6, struct.pack('<H', 4)),
      make_paginated_tag(7, b'\xAA\xBB\xCC\xDD'),
  ])
  group_exact = b''.join([
      make_paginated_tag(2, struct.pack('<H', 0x0020)),
      make_paginated_tag(3, struct.pack('<B', 1)),
      make_paginated_tag(4, struct.pack('<B', 0)),
      make_paginated_tag(5, struct.pack('<B', 1)),
      make_paginated_tag(6, struct.pack('<H', 3)),
      make_paginated_tag(7, b'\x11\x22\x33', exact=True),
  ])
  tok_tag = make_paginated_tag(0xFD, struct.pack('<I', 0))
  uuid_tag = make_paginated_tag(0xFE, b'\x00' * 16)
  fw_seeds.append(bytes([45]) + group_compact + group_exact + tok_tag)
  fw_seeds.append(bytes([46]) + req_v1_fw +
                  struct.pack('<BBIHHB', 0x0A, 9, 0, 1, 2, 0))
  # Case 47: initial_page=1 + count + compact group + uuid + token (9 records)
  init_payload = (make_paginated_tag(1, struct.pack('<B', 2)) +
                  group_compact + uuid_tag + tok_tag)
  fw_seeds.append(bytes([47, 1]) + resp_v1_fw +
                  struct.pack('<BBH', 0x0A, 0, 9) + init_payload)
  # Case 47: initial_page=0 (continuation) + exact group + token (7 records)
  cont_payload = group_exact + tok_tag
  fw_seeds.append(bytes([47, 0]) + resp_v1_fw +
                  struct.pack('<BBH', 0x0A, 0, 7) + cont_payload)
  # Case 48: ISSU State Change Event (version=0, id=2, class=0, state=0)
  issu_evt_data = (struct.pack('<BIB', 0, 1, 2) +
                   struct.pack('<HHB', 1, 10, 0) +
                   struct.pack('<HHB', 1, 20, 0))
  fw_seeds.append(bytes([48]) + evt_v1_fw +
                  struct.pack('<BBBHB', 0, 0x02, 0x00, 0, len(issu_evt_data)) +
                  issu_evt_data)
  extra['nsm_firmware_utils_fuzzer'] = fw_seeds

  # Device configuration: paged supported device modes req/resp
  dc_seeds = []
  req_v1_dc = make_hdr(0x80, 9, 5)
  resp_v1_dc = make_hdr(0x00, 9, 5)
  dc_seeds.append(bytes([39]) + req_v1_dc + struct.pack('<BBI', 0x82, 4, 0))
  for max_m, modes in ((4, [1, 2]), (1, [1, 2]), (0, [])):
    body = struct.pack('<II', 0, len(modes)) + b''.join(
        struct.pack('<I', m) for m in modes)
    dc_seeds.append(bytes([40]) + struct.pack('<H', max_m) + resp_v1_dc +
                    struct.pack('<BBHH', 0x82, 0, 0, len(body)) + body)
  extra['nsm_device_configuration_fuzzer'] = dc_seeds

  # Network ports: query port telemetry caps, power profile & module inventory
  np_seeds = []
  req_v1_np = make_hdr(0x80, 9, 1)
  resp_v1_np = make_hdr(0x00, 9, 1)
  np_seeds.append(bytes([42]) + req_v1_np + struct.pack('<BB', 0x15, 0))
  caps_body = struct.pack('<BB32s2s', 9, 16, b'\x02\x02' + b'\x00' * 30, b'\x00\x00')
  np_seeds.append(bytes([43]) + resp_v1_np +
                  struct.pack('<BBHH', 0x15, 0, 0, len(caps_body)) + caps_body)
  np_seeds.append(bytes([47]) + req_v1_np + struct.pack('<BB', 0x0D, 0))
  entry0 = struct.pack('<B20s', 0, b'default')
  entry1 = struct.pack('<B20s', 1, b'max-perf')
  for max_e, entries in ((4, [entry0, entry1]), (1, [entry0, entry1]), (0, [])):
    body = struct.pack('<BB', 0, len(entries)) + b''.join(entries)
    np_seeds.append(bytes([48, max_e]) + resp_v1_np +
                    struct.pack('<BBHH', 0x0D, 0, 0, len(body)) + body)
  np_seeds.append(bytes([49]) + req_v1_np + struct.pack('<BBB', 0x0C, 1, 1))
  np_seeds.append(bytes([50]) + resp_v1_np +
                  struct.pack('<BBHH', 0x0C, 0, 0, 0))
  # Module inventory (0x18): 2-byte and 4-byte req, full & empty agg resp, text
  np_seeds.append(bytes([51]) + req_v1_np + struct.pack('<BBH', 0x18, 2, 1))
  np_seeds.append(bytes([51]) + req_v1_np + struct.pack('<BBHH', 0x18, 4, 1, 0))
  mod_records = b''.join([
      make_agg_sample(0, b'SN1234567890    '),
      make_agg_sample(1, b'NVIDIA          '),
      make_agg_sample(2, b'MMA4Z00-NS      '),
      make_agg_sample(3, struct.pack('<B', 8)),
      make_agg_sample(4, b'20261218'),
      make_agg_sample(5, struct.pack('<I', 0x01020304)),
      make_agg_sample(6, b'A1  '),
      make_agg_sample(7, struct.pack('<B', 2)),
      make_agg_sample(0xFF, struct.pack('<Q', 0)),
  ])
  np_seeds.append(bytes([52]) + resp_v1_np + struct.pack('<BBH', 0x18, 0, 9) +
                  mod_records)
  np_seeds.append(bytes([52]) + resp_v1_np + struct.pack('<BBH', 0x18, 0, 0))
  np_seeds.append(bytes([53, 1, 32, 0]) + b' \x00NVI\x01\xffDIA  \x00')
  np_seeds.append(bytes([53, 0, 4, 0xFF]) + b'NVIDIA          ')
  extra['nsm_network_ports_fuzzer'] = np_seeds

  # Platform environmental: get pstate req/resp + enforced power limit event
  pe_seeds = []
  req_v1_pe = make_hdr(0x80, 9, 3)
  evt_v1_pe = make_hdr(0xC0, 9, 3)
  pe_seeds.append(bytes([122]) + req_v1_pe + struct.pack('<BB', 0x42, 0))
  pe_seeds.append(bytes([123]) + resp_v1_env +
                  struct.pack('<BBHHI', 0x42, 0, 0, 4, 2))
  epl_data = (struct.pack('<H', 2) +
              make_agg_sample(0, struct.pack('<I', 700000)) +
              make_agg_sample(1, struct.pack('<I', 1000000)))
  for max_r in (4, 1, 0):
    pe_seeds.append(bytes([124, max_r]) + evt_v1_pe +
                    struct.pack('<BBBHB', 0, 0x03, 0x00, 0, len(epl_data)) +
                    epl_data)
  extra['nsm_platform_environmental_fuzzer'] = pe_seeds

  return extra


def main() -> None:
  out_dir = sys.argv[1]
  common_seeds = build_common_seeds()

  for bin_path in sorted(glob.glob(os.path.join(out_dir, 'decode_*_fuzzer'))):
    name = os.path.basename(bin_path)
    if name == 'decode_get_error_injection_payload_resp_fuzzer':
      seeds = build_ei_resp_seeds()
    elif name == 'decode_nsm_provide_token_req_fuzzer':
      hdr = make_hdr(0x80, 10, 4)
      seeds = common_seeds + [
          hdr + struct.pack('<BBHH', 0x01, 0, 16, 0) + (b'\x41' * 65535),
          hdr + struct.pack('<BBHH', 0x01, 0, 0, 0) + (b'\x00' * 65535),
      ]
    else:
      seeds = common_seeds
    write_zip(os.path.join(out_dir, f'{name}_seed_corpus.zip'), seeds)

  extra_module_seeds = build_extra_module_seeds()
  for name, (mtype, count) in sorted(MODULE_SPECS.items()):
    if os.path.exists(os.path.join(out_dir, name)):
      seeds = build_module_seeds(mtype, count) + extra_module_seeds.get(
          name, [])
      write_zip(
          os.path.join(out_dir, f'{name}_seed_corpus.zip'),
          seeds,
      )

  if os.path.exists(os.path.join(out_dir, 'nsm_fpga_fuzzer')):
    write_zip(
        os.path.join(out_dir, 'nsm_fpga_fuzzer_seed_corpus.zip'),
        build_fpga_seeds(),
    )


if __name__ == '__main__':
  main()
