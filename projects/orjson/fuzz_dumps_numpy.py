#!/usr/bin/python3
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

"""dumps() on numpy arrays.

A short byte pattern is tiled over the array. Independent random elements
average out, so they never produce an array whose elements all print long.
"""

import sys

import atheris
import numpy as np
import orjson

DTYPES = [
    "f8", "f8", "f8", "f4", "f4", "f2", "i8", "i4", "i2", "i1", "u8", "u4", "u2", "u1", "?",
    "M8[ns]", "M8[s]",
]


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    dtype = np.dtype(fdp.PickValueInList(DTYPES))
    top = 1 << fdp.ConsumeIntInRange(0, 14)
    count = fdp.ConsumeIntInRange(top // 2, top)
    rows = fdp.PickValueInList([1, 1, 1, 2, 3])
    option = orjson.OPT_SERIALIZE_NUMPY
    if fdp.ConsumeIntInRange(0, 7) == 1:
        option |= orjson.OPT_INDENT_2
    width = dtype.itemsize * fdp.ConsumeIntInRange(1, 4)
    pattern = fdp.ConsumeBytes(width).ljust(width, b"\0")
    if dtype.kind == "b":
        pattern = bytes(b & 1 for b in pattern)

    size = count * dtype.itemsize
    raw = (pattern * (size // width + 1))[:size]
    array = np.frombuffer(raw, dtype=dtype)
    if rows > 1:
        array = np.ascontiguousarray(np.tile(array, (rows, 1)))
    try:
        orjson.dumps(array, option=option)
    except orjson.JSONEncodeError:
        pass


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
