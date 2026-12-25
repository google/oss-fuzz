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

"""dumps() on lists, tuples and dicts of mixed scalars.

Few input bytes describe large values: each run is one scalar repeated a
number of times spread evenly over powers of two. Output must round-trip.
"""

import json
import math
import sys

import atheris
import orjson

MAX_WEIGHT = 1 << 17
MAX_ROUND_TRIP = 1 << 15


def size(fdp, max_bits):
    top = 1 << fdp.ConsumeIntInRange(0, max_bits)
    return fdp.ConsumeIntInRange(top // 2, top)


def scalar(fdp):
    kind = fdp.ConsumeIntInRange(0, 4)
    if kind == 0:
        return fdp.ConsumeInt(8)
    if kind == 1:
        value = fdp.ConsumeFloat()
        return value if math.isfinite(value) else 0.5
    if kind == 2:
        return fdp.PickValueInList([None, True, False])
    return fdp.ConsumeUnicodeNoSurrogates(8) * size(fdp, 10)


def container(fdp, depth):
    items = []
    for _ in range(fdp.ConsumeIntInRange(1, 4)):
        if depth and fdp.ConsumeIntInRange(0, 7) == 1:
            items.append(container(fdp, depth - 1))
            continue
        value = scalar(fdp)
        # Bound the output size as well as the item count.
        weight = len(value) if isinstance(value, str) else 1
        items += [value] * min(size(fdp, 11), 1 + MAX_WEIGHT // (weight + 1))
    if fdp.ConsumeIntInRange(0, 3) == 1:
        return {f"{i}": item for i, item in enumerate(items)}
    return items


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    option = orjson.OPT_INDENT_2 if fdp.ConsumeIntInRange(0, 7) == 1 else None
    value = container(fdp, 3)
    encoded = orjson.dumps(value, option=option)
    if len(encoded) <= MAX_ROUND_TRIP and json.loads(encoded) != value:
        raise AssertionError("dumps() output does not round-trip")


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
