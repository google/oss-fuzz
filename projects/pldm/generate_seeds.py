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
"""Deterministic structured seed corpus generator for pldm OSS-Fuzz targets.

Constructs structurally-valid PLDM Firmware Update v1 packages (DSP0267) with
valid UUID magic, record/descriptor TLVs, component headers, IEEE CRC-32 header
checksums, and exact payload sizes, plus FRU record tables and GetFRURecordTable
responses (DSP0257) so libFuzzer starts past header/checksum gates.
"""

import os
import struct
import sys
import zlib

PLDM_FWUP_UUID_V1 = bytes([
    0xF0, 0x18, 0x87, 0x8C, 0xCB, 0x7D, 0x49, 0x43,
    0x98, 0x00, 0xA0, 0x2F, 0x05, 0x9A, 0xCA, 0x02,
])
TIMESTAMP_104 = bytes([
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x19, 0x0C, 0xE5, 0x07, 0x00,
])


def build_descriptor(desc_type: int, data: bytes) -> bytes:
    return struct.pack("<HH", desc_type, len(data)) + data


def build_vendor_descriptor(title_type: int, title: bytes, data: bytes) -> bytes:
    body = struct.pack("<BB", title_type, len(title)) + title + data
    return build_descriptor(0xFFFF, body)


def build_fd_record(
    bitmap: bytes,
    version: bytes,
    descriptors: list[bytes],
    pkg_data: bytes = b"",
    option_flags: int = 1,
    version_str_type: int = 1,
) -> bytes:
    desc_blob = b"".join(descriptors)
    record_len = 11 + len(bitmap) + len(version) + len(desc_blob) + len(pkg_data)
    header = struct.pack(
        "<HBIBBH",
        record_len,
        len(descriptors),
        option_flags,
        version_str_type,
        len(version),
        len(pkg_data),
    )
    return header + bitmap + version + desc_blob + pkg_data


def build_comp_info(
    classification: int,
    identifier: int,
    offset: int,
    payload_size: int,
    version: bytes,
    stamp: int = 0xFFFFFFFF,
    options: int = 0,
    activation: int = 0,
    version_str_type: int = 1,
) -> bytes:
    return (
        struct.pack(
            "<HHIHHIIBB",
            classification,
            identifier,
            stamp,
            options,
            activation,
            offset,
            payload_size,
            version_str_type,
            len(version),
        )
        + version
    )


def build_pldm_package(
    pkg_version: bytes,
    bitmap_bits: int,
    fd_records: list[bytes],
    comp_specs: list[tuple[int, int, bytes, bytes]],
    *,
    pkg_version_str_type: int = 1,
    corrupt_crc: bool = False,
    offset_delta: int = 0,
    extra_tail: bytes = b"",
    header_version: int = 1,
) -> bytes:
    """Build a complete PLDM Firmware Update package."""
    # First compute exact header size so component offsets match pkgHeaderSize.
    # Package header info: 16 (UUID) + 1 (ver) + 2 (hdrSize) + 13 (ts) +
    # 2 (bitmapBits) + 1 (strType) + 1 (strLen) + len(pkg_version) = 36 + len.
    fd_area = struct.pack("<B", len(fd_records)) + b"".join(fd_records)
    comp_area_len = 2 + sum(22 + len(ver) for _, _, ver, _ in comp_specs)
    pkg_header_size = 36 + len(pkg_version) + len(fd_area) + comp_area_len + 4

    comp_infos = []
    payloads = []
    running_offset = pkg_header_size + offset_delta
    for idx, (cls_id, comp_id, ver, payload) in enumerate(comp_specs):
        comp_infos.append(
            build_comp_info(
                cls_id,
                comp_id,
                running_offset,
                len(payload),
                ver,
                options=idx & 0x3,
                activation=(idx * 4) & 0xF,
            )
        )
        payloads.append(payload)
        running_offset += len(payload)

    comp_area = struct.pack("<H", len(comp_infos)) + b"".join(comp_infos)
    pkg_hdr_info = (
        PLDM_FWUP_UUID_V1
        + struct.pack("<BH", header_version, pkg_header_size)
        + TIMESTAMP_104
        + struct.pack("<HBB", bitmap_bits, pkg_version_str_type, len(pkg_version))
        + pkg_version
    )
    header_wo_crc = pkg_hdr_info + fd_area + comp_area
    assert len(header_wo_crc) + 4 == pkg_header_size
    crc = zlib.crc32(header_wo_crc) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 0x1
    return header_wo_crc + struct.pack("<I", crc) + b"".join(payloads) + extra_tail


def generate_package_parser_seeds(out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    uuid1 = bytes(range(0x10, 0x20))
    uuid2 = bytes(range(0x20, 0x30))
    iana = struct.pack("<I", 5703)

    seeds: dict[str, bytes] = {}

    # 1. Minimal valid single-descriptor, single-component package.
    seeds["valid_single.bin"] = build_pldm_package(
        b"v1.0",
        8,
        [build_fd_record(b"\x01", b"dev1", [build_descriptor(0x0002, uuid1)])],
        [(10, 100, b"comp1", b"\xAA" * 16)],
    )

    # 2. Multi-record, multi-descriptor (including vendor-defined 0xFFFF and
    #    non-empty FirmwareDevicePackageData), multi-component package.
    seeds["valid_multi_vendor.bin"] = build_pldm_package(
        b"VersionString1",
        8,
        [
            build_fd_record(
                b"\x07",
                b"DeviceSetA",
                [
                    build_descriptor(0x0000, struct.pack("<H", 0x1AE0)),
                    build_descriptor(0x0001, iana),
                    build_descriptor(0x0002, uuid1),
                    build_vendor_descriptor(1, b"OpenBMC", b"\x12\x34\x56"),
                ],
                pkg_data=b"\xDE\xAD\xBE\xEF",
                option_flags=0x03,
            ),
            build_fd_record(
                b"\x05",
                b"DeviceSetB",
                [
                    build_descriptor(0x0002, uuid2),
                    build_descriptor(0x0100, struct.pack("<H", 0x0042)),
                ],
                pkg_data=b"",
                option_flags=0x00,
            ),
        ],
        [
            (10, 100, b"FW_A", b"\x11" * 12),
            (10, 200, b"FW_B", b"\x22" * 8),
            (11, 300, b"FW_C", b"\x33" * 4),
        ],
    )

    # 3. Multi-byte componentBitmapBitLength (16 and 32 bits) with high bits set.
    seeds["valid_bitmap16.bin"] = build_pldm_package(
        b"bm16",
        16,
        [
            build_fd_record(
                b"\x81\x80",
                b"set16",
                [build_descriptor(0x0001, iana)],
            )
        ],
        [(1, 1, b"c0", b"\x01" * 8), (1, 2, b"c1", b"\x02" * 8)],
    )
    seeds["valid_bitmap32.bin"] = build_pldm_package(
        b"bm32",
        32,
        [
            build_fd_record(
                b"\xFF\x00\xAA\x01",
                b"set32",
                [build_vendor_descriptor(2, b"G\x00BMC", b"\x00\xFF")],
                pkg_data=b"pkg",
            )
        ],
        [(2, 2, b"c\x01\x7f", b"\x03" * 4)],
    )

    # 4. Non-printable bytes in version strings (exercises utils::toString loop).
    seeds["valid_nonprint.bin"] = build_pldm_package(
        b"v\x00\x01\x80\xff",
        8,
        [
            build_fd_record(
                b"\x01",
                b"d\x07\xfe",
                [build_vendor_descriptor(1, b"T\x01\xff", b"\x42")],
            )
        ],
        [(10, 1, b"c\x00\x99", b"\x55" * 4)],
    )

    # 5. Targeted validation/error-path seeds.
    seeds["err_bad_crc.bin"] = build_pldm_package(
        b"badcrc",
        8,
        [build_fd_record(b"\x01", b"d1", [build_descriptor(0x0002, uuid1)])],
        [(10, 100, b"c1", b"\xAA" * 8)],
        corrupt_crc=True,
    )
    seeds["err_bad_offset.bin"] = build_pldm_package(
        b"badoff",
        8,
        [build_fd_record(b"\x01", b"d1", [build_descriptor(0x0002, uuid1)])],
        [(10, 100, b"c1", b"\xAA" * 8)],
        offset_delta=4,
    )
    seeds["err_bad_total_size.bin"] = build_pldm_package(
        b"badlen",
        8,
        [build_fd_record(b"\x01", b"d1", [build_descriptor(0x0002, uuid1)])],
        [(10, 100, b"c1", b"\xAA" * 8)],
        extra_tail=b"\x00\x00",
    )
    seeds["err_unsupported_ver.bin"] = build_pldm_package(
        b"ver2",
        8,
        [build_fd_record(b"\x01", b"d1", [build_descriptor(0x0002, uuid1)])],
        [(10, 100, b"c1", b"\xAA" * 8)],
        header_version=2,
    )

    for name, content in seeds.items():
        with open(os.path.join(out_dir, name), "wb") as fh:
            fh.write(content)


def build_fru_record(
    rsi: int,
    rec_type: int,
    encode_type: int,
    tlvs: list[tuple[int, bytes]],
) -> bytes:
    body = b"".join(struct.pack("<BB", t, len(v)) + v for t, v in tlvs)
    return struct.pack("<HBBB", rsi, rec_type, len(tlvs), encode_type) + body


def build_get_fru_table_resp(fru_table: bytes, cc: int = 0) -> bytes:
    # PLDM header (3 bytes): instance=0, type=PLDM_FRU(4), cmd=GetFRURecordTable(2)
    hdr = struct.pack("<BBB", 0x00, 0x04, 0x02)
    # Response payload: completion_code (1B), next_data_transfer_handle (4B),
    # transfer_flag (1B = PLDM_START_AND_END=0x05), fru_table, pad + CRC32.
    pad_len = (-len(fru_table)) % 4
    padded = fru_table + (b"\x00" * pad_len)
    crc = zlib.crc32(padded) & 0xFFFFFFFF
    payload = struct.pack("<BIB", cc, 0, 0x05) + padded + struct.pack("<I", crc)
    return hdr + payload


def generate_fru_table_seeds(out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    rec1 = build_fru_record(
        1, 1, 1, [(1, b"Chassis"), (2, b"ModelX"), (3, b"SN12345"), (4, b"PN999")]
    )
    rec2 = build_fru_record(
        2, 254, 1, [(1, b"\x01\x02\x03\x04"), (2, b"OEMVendor")]
    )
    rec_empty_fields = build_fru_record(3, 1, 1, [])

    seeds: dict[str, bytes] = {
        "fru_single.bin": rec1,
        "fru_multi.bin": rec1 + rec2,
        "fru_empty_fields.bin": rec_empty_fields + rec1,
        "fru_truncated_hdr.bin": rec1[:4],
        "fru_truncated_tlv.bin": rec1[:-2],
        "pldm_resp_single.bin": build_get_fru_table_resp(rec1),
        "pldm_resp_multi.bin": build_get_fru_table_resp(rec1 + rec2),
        "pldm_resp_err_cc.bin": build_get_fru_table_resp(rec1, cc=1),
    }

    for name, content in seeds.items():
        with open(os.path.join(out_dir, name), "wb") as fh:
            fh.write(content)


def main(root: str) -> None:
    generate_package_parser_seeds(os.path.join(root, "seeds", "package_parser"))
    generate_fru_table_seeds(os.path.join(root, "seeds", "fru_table"))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"Usage: {sys.argv[0]} <output_root>")
    main(sys.argv[1])
