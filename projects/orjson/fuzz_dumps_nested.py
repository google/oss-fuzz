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

"""dumps() on deeply nested containers.

The output buffer doubles in size, so a missing capacity check only shows
when the output ends just past a power of two. Half of the inputs therefore
stay close to the recursion limit, where the run of closers is longest.
"""

import sys

import atheris
import orjson

MAX_DEPTH = 254


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    option = orjson.OPT_INDENT_2 if fdp.ConsumeIntInRange(0, 7) == 1 else None
    depth = fdp.ConsumeIntInRange(0, MAX_DEPTH)
    if fdp.ConsumeBool():
        depth = MAX_DEPTH - depth // 4
    use_dicts = fdp.ConsumeIntInRange(0, 3) == 1
    value = []
    for _ in range(depth):
        value = {"k": value} if use_dicts and fdp.ConsumeBool() else [value]
    value = [value] * fdp.ConsumeIntInRange(1, 64)
    try:
        orjson.dumps(value, option=option)
    except orjson.JSONEncodeError:
        pass  # Recursion limit.


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
