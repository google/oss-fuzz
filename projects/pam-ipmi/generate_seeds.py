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
"""Generate deterministic seed corpora for pam-ipmi fuzz targets."""

import os
import struct
import sys
import zipfile


def write_zip(zip_path: str, seeds: dict[str, bytes]) -> None:
  with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for name, payload in sorted(seeds.items()):
      info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
      zf.writestr(info, payload)


def pack_metapass(
    hashsize: int, ivsize: int, datasize: int, padsize: int, macsize: int
) -> bytes:
  # struct metapassstruct on x86_64:
  #   char signature[10]; unsigned char reserved[2]; 4 bytes padding;
  #   5 x uint64_t (size_t) = 56 bytes total.
  return struct.pack(
      "<10s2s4x5Q",
      b"=OPENBMC=\x00",
      b"\x00\x00",
      hashsize,
      ivsize,
      datasize,
      padsize,
      macsize,
  )


def build_pam_ipmi_seeds(repo_dir: str, legacy_corpus_dir: str) -> dict[str, bytes]:
  seeds: dict[str, bytes] = {}

  # Preserve any legacy corpus files wrapped as raw mode (mode 0).
  if os.path.isdir(legacy_corpus_dir):
    for fname in sorted(os.listdir(legacy_corpus_dir)):
      fpath = os.path.join(legacy_corpus_dir, fname)
      if os.path.isfile(fpath):
        with open(fpath, "rb") as f:
          seeds[f"legacy_{fname}"] = f.read()

  # Load upstream shipped key_file and ipmi_pass_64 exact-fit encrypted fixture.
  with open(os.path.join(repo_dir, "key_file"), "rb") as f:
    shipped_key = f.read()[:8]
  with open(os.path.join(repo_dir, "ipmi_pass_64"), "rb") as f:
    shipped_pass = f.read()

  # Mode 0: valid upstream fixture with matching 8-byte key_file.
  # Layout: mode=0, flags=0x02 (8B key, valid file), key(8), user_len, pass_len,
  #         user, pass, file_bytes.
  seeds["mode0_shipped_fixture"] = (
      bytes([0, 0x02])
      + shipped_key
      + bytes([4, 8])
      + b"root"
      + b"0penBmc1"
      + shipped_pass
  )
  # Mode 0: first-boot creation (missing password file).
  seeds["mode0_first_boot"] = (
      bytes([0, 0x0A]) + shipped_key + bytes([4, 7]) + b"root" + b"0penBmc"
  )
  # Mode 0: empty password file.
  seeds["mode0_empty_file"] = (
      bytes([0, 0x02]) + shipped_key + bytes([5, 6]) + b"admin" + b"secret"
  )
  # Mode 0: missing key file and invalid args.
  seeds["mode0_missing_key"] = (
      bytes([0, 0x06]) + shipped_key + bytes([4, 4]) + b"root" + b"pass"
  )
  seeds["mode0_overlong_path"] = (
      bytes([0, 0x22]) + shipped_key + bytes([4, 4]) + b"root" + b"pass"
  )
  seeds["mode0_bad_dir"] = (
      bytes([0, 0x42]) + shipped_key + bytes([4, 4]) + b"root" + b"pass"
  )

  # Mode 1: authenticated encrypted file + second roundtrip update.
  # Layout: mode=1, opts, key_seed(8), hash(64), iv(16), u1_len, u1, p1_len, p1,
  #         u2_len, u2, p2_len, p2, plaintext...
  base_auth = (
      bytes([1, 0x08])
      + shipped_key
      + (b"H" * 64)
      + (b"I" * 16)
      + bytes([4]) + b"root"
      + bytes([8]) + b"newpass1"
      + bytes([5]) + b"admin"
      + bytes([8]) + b"newpass2"
      + b"root:oldpass\nroot2:keepme\n\nuser3:abc\n"
  )
  seeds["mode1_auth_roundtrip"] = base_auth
  # Mode 1: zero-datasize header.
  seeds["mode1_zero_data"] = (
      bytes([1, 0x08])
      + shipped_key
      + (b"H" * 64)
      + (b"I" * 16)
      + bytes([4]) + b"root"
      + bytes([4]) + b"pass"
      + bytes([4]) + b"root"
      + bytes([5]) + b"pass2"
  )
  # Mode 1: tampered ciphertext (HMAC failure), shifted datasize, oversized mac.
  for name, opts in [
      ("mode1_tampered_ctext", 0x02),
      ("mode1_shifted_size", 0x04),
      ("mode1_oversized_mac", 0x06),
  ]:
    seeds[name] = (
        bytes([1, opts])
        + shipped_key
        + (b"H" * 64)
        + (b"I" * 16)
        + bytes([4]) + b"root"
        + bytes([4]) + b"pass"
        + bytes([4]) + b"root"
        + bytes([4]) + b"pass"
        + b"root:oldpass\n"
    )

  # Mode 2: pam_sm_chauthtok (valid special group user -> updates file).
  seeds["mode2_chauthtok_update"] = (
      bytes([2, 0x00])
      + shipped_key
      + bytes([4]) + b"root"
      + bytes([8]) + b"0penBmc1"
      + bytes([0x13])  # has_group=1, n_members=1, match_user=1
      + bytes([5]) + b"debug"
  )
  # Mode 2: pam_sm_chauthtok password exceeding 20-byte IPMI limit.
  seeds["mode2_chauthtok_too_long"] = (
      bytes([2, 0x00])
      + shipped_key
      + bytes([4]) + b"root"
      + bytes([25]) + (b"P" * 25)
      + bytes([0x13])
      + bytes([0])
  )
  # Mode 2: PAM_PRELIM_CHECK & default spec_pass_file (lock busy).
  seeds["mode2_chauthtok_prelim"] = bytes([2, 0x01]) + shipped_key + b"\x00" * 8
  seeds["mode2_chauthtok_default_file"] = (
      bytes([2, 0x00])
      + shipped_key
      + bytes([4]) + b"root"
      + bytes([6]) + b"0penBm"
      + bytes([0x33])  # default spec_pass_file + lock_fail=1
      + bytes([0])
  )

  # Mode 3: direct encrypt_decrypt_data (valid roundtrip + bad padding + bad MAC).
  for name, ctrl in [
      ("mode3_aes128_ok", 0x00),
      ("mode3_aes256_bad_pad", 0x11),
      ("mode3_bad_mac", 0x20),
      ("mode3_invalid_inputs", 0x08),
  ]:
    seeds[name] = (
        bytes([3, ctrl])
        + (b"K" * 32)
        + (b"V" * 16)
        + b"root:0penBmc\nadmin:secret\n"
    )

  return seeds


def build_pwfile_seeds(repo_dir: str) -> dict[str, bytes]:
  seeds: dict[str, bytes] = {}
  with open(os.path.join(repo_dir, "ipmi_pass_64"), "rb") as f:
    shipped_pass = f.read()

  # Even first byte -> parse_pwfile(data+1, size-1)
  seeds["parse_shipped_exact"] = bytes([0, 0]) + shipped_pass
  seeds["parse_header_only"] = bytes([0, 0]) + pack_metapass(0, 0, 0, 0, 0)
  seeds["parse_bad_sig"] = bytes([0, 0]) + b"X" + shipped_pass[1:]
  seeds["parse_short"] = bytes([0, 0]) + b"=OPENBMC="
  seeds["parse_overflow_hash"] = bytes([0, 4]) + pack_metapass(
      (1 << 64) - 1, 16, 16, 0, 32
  )
  seeds["parse_overflow_iv"] = bytes([0, 0]) + pack_metapass(
      8, 100, 0, 0, 0
  ) + (b"A" * 8)
  seeds["parse_overflow_data"] = bytes([0, 0]) + pack_metapass(
      8, 8, 100, 0, 0
  ) + (b"A" * 16)
  seeds["parse_overflow_pad"] = bytes([0, 0]) + pack_metapass(
      8, 8, 8, 100, 0
  ) + (b"A" * 24)
  seeds["parse_overflow_mac"] = bytes([0, 0]) + pack_metapass(
      8, 8, 8, 8, 100
  ) + (b"A" * 32)

  # Odd first byte -> merge_user_entry(data+1, size-1)
  seeds["merge_replace_multi"] = (
      bytes([1, 0x06, 4, 8])
      + b"root"
      + b"NewPass1"
      + b"a:1\nroot:old\nroot2:keep\nroot:dup\n\n\nb:2"
  )
  seeds["merge_append_null_old"] = bytes([1, 0x01, 4, 7]) + b"root" + b"0penBmc"
  seeds["merge_embedded_nul"] = (
      bytes([1, 0x02, 1, 1]) + b"c" + b"3" + b"a:1\n\x00b:2\n"
  )
  seeds["merge_prefix_collision"] = (
      bytes([1, 0x00, 4, 3])
      + b"root"
      + b"new"
      + b"rootling:x\nroot\nroot2:keepme\n"
  )
  return seeds


def build_ipmicheck_seeds() -> dict[str, bytes]:
  seeds: dict[str, bytes] = {}
  # Valid IPMI special-group user within 16/20 limits.
  seeds["check_valid_user"] = (
      bytes([0x00, 0x13, 4]) + b"root" + bytes([7]) + b"0penBmc" + bytes([4]) + b"ipmi"
  )
  # Exceeds 20-byte password limit.
  seeds["check_long_pass"] = (
      bytes([0x00, 0x13, 4])
      + b"root"
      + bytes([24])
      + (b"A" * 24)
      + bytes([4])
      + b"ipmi"
  )
  # Exceeds 16-byte username limit.
  seeds["check_long_user"] = (
      bytes([0x00, 0x13, 20])
      + (b"u" * 20)
      + bytes([6])
      + b"pass12"
      + bytes([4])
      + b"ipmi"
  )
  # Prelim check, missing option, prefix without '=', non-member user, errors.
  seeds["check_prelim"] = bytes([0x01, 0x00, 4]) + b"root" + bytes([4]) + b"pass"
  seeds["check_no_opt"] = bytes([0x20, 0x00, 4]) + b"root" + bytes([4]) + b"pass"
  seeds["check_bad_opt"] = bytes([0x60, 0x00, 4]) + b"root" + bytes([4]) + b"pass"
  seeds["check_authtok_err"] = bytes([0x02, 0x00, 4]) + b"root" + bytes([4]) + b"pass"
  seeds["check_user_err"] = bytes([0x04, 0x00, 4]) + b"root" + bytes([4]) + b"pass"
  return seeds


def main() -> int:
  if len(sys.argv) != 4:
    print(f"Usage: {sys.argv[0]} <repo_dir> <legacy_corpus_dir> <out_dir>")
    return 1
  repo_dir, legacy_corpus_dir, out_dir = sys.argv[1:4]
  write_zip(
      os.path.join(out_dir, "pam_ipmi_fuzzer_seed_corpus.zip"),
      build_pam_ipmi_seeds(repo_dir, legacy_corpus_dir),
  )
  write_zip(
      os.path.join(out_dir, "pam_ipmi_pwfile_fuzzer_seed_corpus.zip"),
      build_pwfile_seeds(repo_dir),
  )
  write_zip(
      os.path.join(out_dir, "pam_ipmicheck_fuzzer_seed_corpus.zip"),
      build_ipmicheck_seeds(),
  )
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
