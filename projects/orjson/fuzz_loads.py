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

"""loads() on raw bytes, compared with the standard library.

If orjson accepts a document, json must accept it and agree on the value.
"""

import json
import sys

import atheris
import orjson


def same(a, b):
    """Compares orjson's value (a) with json's (b)."""
    if isinstance(a, float) and type(b) is int:
        # orjson returns integers outside the 64-bit range as floats.
        return a == float(b)
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return list(a) == list(b) and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(map(same, a, b))
    return a == b


def TestOneInput(data):
    try:
        got = orjson.loads(data)
    except orjson.JSONDecodeError:
        return
    try:
        want = json.loads(data.decode("utf-8"))
        ok = same(got, want)
    except (RecursionError, OverflowError):
        return
    if not ok:
        raise AssertionError(f"orjson {got!r} != json {want!r}")


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
