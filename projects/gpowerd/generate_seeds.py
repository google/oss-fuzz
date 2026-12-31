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
"""Generates deterministic seed corpora for gPowerD fuzz targets."""

import hashlib
import os
import struct
import sys
import zipfile


def varint(val: int) -> bytes:
  if val < 0:
    val &= (1 << 64) - 1
  out = bytearray()
  while True:
    b = val & 0x7F
    val >>= 7
    if val:
      out.append(b | 0x80)
    else:
      out.append(b)
      break
  return bytes(out)


def f_varint(num: int, val: int) -> bytes:
  return varint((num << 3) | 0) + varint(val)


def f_bytes(num: int, data: bytes) -> bytes:
  return varint((num << 3) | 2) + varint(len(data)) + data


def f_str(num: int, text: str) -> bytes:
  return f_bytes(num, text.encode('utf-8'))


def f_map_entry(num: int, key: str, val_msg: bytes) -> bytes:
  return f_bytes(num, f_str(1, key) + f_bytes(2, val_msg))


def make_system_state(node: str = 'node-1', boot_cnt: int = 1,
                      power_st: int = 2) -> bytes:
  boot = f_varint(1, boot_cnt) + f_varint(2, 5000) + f_varint(3, 3)
  power = f_varint(1, power_st) + f_varint(2, 1)
  daemon = f_varint(1, 0) + f_varint(2, 1)
  unit = f_varint(1, 1)
  node_st = (f_map_entry(1, 'gpowerd', daemon) + f_bytes(2, boot) +
             f_bytes(3, power) + f_map_entry(4, 'multi-user.target', unit))
  return f_varint(1, 1000) + f_map_entry(2, node, node_st)


def make_boot_cond(node: str = 'node-1', boot_cnt: int = 2,
                   cmp_type: int = 4, abort: bool = False) -> bytes:
  boot = f_varint(1, boot_cnt)
  node_st = f_bytes(2, boot)
  sc = (f_str(1, node) + f_varint(2, cmp_type) + f_bytes(3, node_st) +
        (f_varint(4, 1) if abort else b''))
  return f_bytes(3, sc)


def make_timeout_cond(timeout_ms: int = 5000, abort: bool = True) -> bytes:
  tc = f_varint(1, timeout_ms) + (f_varint(3, 1) if abort else b'')
  return f_bytes(4, tc)


def make_deadline_cond(sec: int = 1719657700, abort: bool = False) -> bytes:
  ts = f_varint(1, sec)
  tc = f_bytes(2, ts) + (f_varint(3, 1) if abort else b'')
  return f_bytes(4, tc)


def make_any_of(conds: list[bytes]) -> bytes:
  return f_bytes(1, b''.join(f_bytes(1, c) for c in conds))


def make_all_of(conds: list[bytes]) -> bytes:
  return f_bytes(2, b''.join(f_bytes(1, c) for c in conds))


def make_action(node: str = 'node-1', name: str = '',
                target_type: int = 1, action_type: int = 1,
                severity: int = 1) -> bytes:
  comp = f_str(1, node) + (f_str(2, name) if name else b'') + f_varint(
      3, target_type)
  return f_varint(1, action_type) + f_varint(2, severity) + f_bytes(3, comp)


def make_flight_record(flight: str = 'fl-1', step: str = 'st-1') -> bytes:
  return f_str(2, flight) + f_str(6, step)


def make_start_req(precond: bytes, action: bytes, validation: bytes) -> bytes:
  return (f_str(1, 'caller-1') + f_bytes(2, precond) + f_bytes(3, action) +
          f_bytes(4, validation) + f_bytes(5, make_flight_record()))


def write_zip(path: str, seeds: list[bytes]) -> None:
  with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
    for idx, data in enumerate(seeds):
      digest = hashlib.sha1(data).hexdigest()[:12]
      info = zipfile.ZipInfo(f'seed_{idx:04d}_{digest}.bin')
      info.date_time = (2026, 1, 1, 0, 0, 0)
      info.compress_type = zipfile.ZIP_DEFLATED
      info.external_attr = 0o644 << 16
      zf.writestr(info, data)


def fdp_random_str(s: bytes) -> bytes:
  # FuzzedDataProvider::ConsumeRandomLengthString terminates on '\' followed
  # by non-'\'; escape backslashes and append "\x5c\x00".
  return s.replace(b'\\', b'\\\\') + b'\\\x00'


def build_action_validation_seeds() -> list[bytes]:
  st = make_system_state('node-1', boot_cnt=1)
  pre = make_any_of([make_boot_cond('node-1', 2, 4), make_timeout_cond(5000)])
  val = make_any_of([make_boot_cond('node-1', 2, 1), make_timeout_cond(10000)])
  req_sys = make_start_req(pre, make_action('node-1', '', 1, 1, 1), val)
  req_per = make_start_req(
      pre, make_action('node-1', '/phys/GPU0', 2, 1, 1), val)
  # FuzzedDataProvider reads integrals from the END of the buffer, bytes from
  # the FRONT. Pack proto bytes at front and scalar tail bytes at end.
  seeds = []
  for req in (req_sys, req_per):
    for flags in (0, 1, 2, 3, 4, 8):
      tail = struct.pack('<QIB', len(req), 3600, flags)
      seeds.append(req + st + tail)
  return seeds


def build_condition_seeds() -> list[bytes]:
  st1 = make_system_state('node-1', boot_cnt=1, power_st=1)
  st2 = make_system_state('node-1', boot_cnt=2, power_st=2)
  conds = [
      make_boot_cond('node-1', 2, 4, abort=False),
      make_boot_cond('node-1', 1, 1, abort=True),
      make_timeout_cond(5000, abort=True),
      make_deadline_cond(1719657700, abort=False),
      make_any_of([make_boot_cond('node-1', 2, 4), make_timeout_cond(1000)]),
      make_all_of([make_boot_cond('node-1', 1, 4), make_deadline_cond()]),
  ]
  seeds = []
  for c in conds:
    # Front: cond + st1 + st2; Back: FDP integrals (consumed in reverse order)
    tail = struct.pack('<QQBBQq', len(st1), len(c), 0, 1, 1024, 120)
    seeds.append(c + st1 + st2 + tail)
  return seeds


def build_redfish_seeds() -> list[bytes]:
  seeds = []
  valid_jsons = [
      b'{"@Message.ExtendedInfo":[{"MessageId":"Base.1.8.1.Success"}]}',
      b'{"@Message.ExtendedInfo":[{"MessageId":"Base.1.8.1.Error"}]}',
      b'{"@Message.ExtendedInfo":[]}',
      b'{"Results":[{"Devpath":"/phys/GPU0","Status":"Success"}]}',
      b'{"Results":[{"Devpath":"/phys/GPU0","Status":"Failed","Message":"e"}]}',
      b'{"Devpaths":["/phys/GPU0"]}',
  ]
  # Mode 0: direct JSON parsing (mode byte at end for FDP)
  for j in valid_jsons:
    seeds.append(fdp_random_str(b'/phys/GPU0') + j + bytes([0, 0]))
    seeds.append(fdp_random_str(b'/phys/GPU0') + j + bytes([1, 0]))
  # Mode 1: redfish::Get / Post
  for j in valid_jsons[:4]:
    seeds.append(fdp_random_str(b'/redfish/v1/Systems/system') +
                 fdp_random_str(b'/phys/GPU0') + j + bytes([0, 0, 1]))
    seeds.append(fdp_random_str(b'/redfish/v1/Systems/system') +
                 fdp_random_str(b'/phys/GPU0') + j + bytes([0, 1, 1]))
  # Mode 2: ValidatePeripheralActionConfig
  act_per = make_action('node-1', '/phys/GPU0', 2, 1, 1)
  seeds.append(fdp_random_str(b'reset_gpu') + fdp_random_str(act_per) +
               b'{"Devpaths":["/phys/GPU0"]}' + bytes([2]))
  # Mode 3: RegisterActionFromConfig
  rf_act = (f_str(1,
                  '/redfish/v1/Systems/system/Actions/ComputerSystem.Reset') +
            f_str(2, '{"ResetType":"ForceRestart"}') + f_str(3, '127.0.0.1') +
            f_varint(4, 80) + f_varint(5, 5))
  ac_sys = (f_str(1, 'cycle') + f_bytes(2, make_action('@self', '', 1, 1, 1)) +
            f_varint(3, 30) + f_bytes(4, rf_act))
  rf_per = (f_str(1, '/redfish/v1/Systems/system/Actions/ResetPerip') +
            f_str(2, '{"Devpaths":["/phys/GPU0"]}') + f_str(3, '127.0.0.1') +
            f_varint(4, 80) + f_varint(5, 5))
  ac_per = (f_str(1, 'gpu_cycle') +
            f_bytes(2, make_action('node-1', '/phys/GPU0', 2, 1, 1)) +
            f_bytes(4, rf_per))
  cfg = f_bytes(2, ac_sys) + f_bytes(2, ac_per)
  seeds.append(fdp_random_str(valid_jsons[0]) + cfg + bytes([1, 3]))
  return seeds


def build_service_action_seeds() -> list[bytes]:
  st1 = make_system_state('node-1', boot_cnt=1, power_st=2)
  st2 = make_system_state('node-1', boot_cnt=2, power_st=2)
  pre = make_any_of([make_boot_cond('node-1', 1, 4), make_timeout_cond(5000)])
  val = make_any_of([make_boot_cond('node-1', 2, 4), make_timeout_cond(10000)])
  req = make_start_req(pre, make_action('node-1', '', 1, 1, 1), val)
  state_log = f_varint(1, 1000) + f_varint(3, 2)
  saved_act = f_bytes(1, req) + f_bytes(2, state_log)
  saved_rec = f_bytes(2, saved_act)
  saved_all = f_bytes(2, saved_rec) + f_str(3, 'boot-1') + f_varint(4, 1)
  seeds = []
  for flags in (0x01, 0x05, 0x21, 0x23, 0x09):
    front = (fdp_random_str(req) + fdp_random_str(st1) + fdp_random_str(st2) +
             saved_all)
    tail = struct.pack('<qIB', 120, 2048, flags)
    seeds.append(front + tail)
  return seeds


def build_textproto_seeds() -> list[bytes]:
  cfg_txt = b"""
max_system_state_bytes: 1048576
condition_validation_options { max_boots: 4 max_timeout_seconds: 3600 }
action_configs {
  action_name: "cycle"
  action {
    action_type: ACTION_TYPE_CYCLE
    action_severity: ACTION_SEVERITY_FORCE
    target_component {
      node_entity_tag: "@self"
      target_type: ACTION_TARGET_TYPE_SYSTEM
    }
  }
  redfish {
    uri: "/redfish/v1/Systems/system/Actions/ComputerSystem.Reset"
    json_body: "{\\"ResetType\\":\\"ForceRestart\\"}"
    ip: "127.0.0.1"
    port: 80
  }
}
"""
  req_txt = b"""
caller_cookie: "fuzz"
precondition {
  any_of {
    conditions {
      state_condition {
        node_entity_tag: "node-1"
        comparison_type: COMPARISON_TYPE_GE
        node_state { boot_state { boot_counter: 1 } }
      }
    }
    conditions { timeout { timeout_ms: 5000 abort: true } }
  }
}
action {
  action_type: ACTION_TYPE_CYCLE
  action_severity: ACTION_SEVERITY_FORCE
  target_component {
    node_entity_tag: "node-1"
    target_type: ACTION_TARGET_TYPE_SYSTEM
  }
}
flight_record { flight_name: "f1" step_id: "s1" }
"""
  st_txt = b"""
epoch_ms: 1000
node_state {
  key: "node-1"
  value {
    boot_state { boot_counter: 2 uptime_ms: 1234 state: BOOT_STATE_BOOTED }
    power_state { state: POWER_STATE_ON power_cycle_counter: 1 }
  }
}
"""
  cond_txt = b"""
any_of {
  conditions {
    state_condition {
      node_entity_tag: "node-1"
      comparison_type: COMPARISON_TYPE_GE
      node_state { boot_state { boot_counter: 2 } }
    }
  }
  conditions { timeout { timeout_ms: 1000 abort: true } }
}
"""
  saved_txt = b"""
boot_id: "boot-1"
boot_counter: 1
saved_action_records {
  actions {
    action_state_log { epoch_ms: 1000 current_state: ACTION_STATE_INIT }
  }
}
"""
  return [
      bytes([0]) + cfg_txt,
      bytes([0]) + b'max_system_state_bytes: -5\n',
      bytes([0]) + b'invalid_field: {\n',
      bytes([1]) + req_txt,
      bytes([2]) + st_txt,
      bytes([3]) + cond_txt,
      bytes([4]) + saved_txt,
  ]


def main() -> None:
  out_dir = sys.argv[1]
  corpora = {
      'action_validation_fuzzer': build_action_validation_seeds(),
      'condition_fuzzer': build_condition_seeds(),
      'redfish_parser_fuzzer': build_redfish_seeds(),
      'service_action_fuzzer': build_service_action_seeds(),
      'parse_text_proto_fuzzer': build_textproto_seeds(),
  }
  for name, seeds in corpora.items():
    if os.path.exists(os.path.join(out_dir, name)):
      write_zip(os.path.join(out_dir, f'{name}_seed_corpus.zip'), seeds)


if __name__ == '__main__':
  main()
