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

"""Key cache correctness, run against a build with a shortened key hash.

build.sh links this target to an orjson whose key hash is cut to a few bits.
Collisions are then common. They must cost speed only, never change a key.
"""

import json
import sys

import atheris
import orjson


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    # The cache outlives a call, so parse several small documents. Restating
    # every key each run keeps a crashing input reproducible on its own.
    keys = [
        fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(1, 64))
        for _ in range(fdp.ConsumeIntInRange(2, 64))
    ]
    for key in keys:
        got = orjson.loads(json.dumps({key: 1}))
        if got != {key: 1}:
            raise AssertionError(f"key {key!r} was parsed as {got!r}")


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
