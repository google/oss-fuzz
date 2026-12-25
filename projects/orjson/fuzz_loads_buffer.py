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

"""loads() on bytearray and memoryview inputs, including released views."""

import sys

import atheris
import orjson


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    # orjson 3.13.0 reads freed memory here. A rare value keeps that crash out of
    # the few runs of OSS-Fuzz's startup check, and fuzzing still finds it.
    release = fdp.ConsumeIntInRange(0, 255) == 0xA5
    step = fdp.ConsumeIntInRange(1, 2)
    start = fdp.ConsumeIntInRange(0, 8)
    # Large enough to leave pymalloc, so AddressSanitizer tracks the memory.
    pad = fdp.ConsumeIntInRange(1024, 4096)
    backing = bytearray(fdp.ConsumeBytes(atheris.ALL_REMAINING) + b" " * pad)

    view = memoryview(backing)[start::step]
    if release:
        view.release()
        del backing
    try:
        orjson.loads(view)
    except orjson.JSONDecodeError:
        return
    if release:
        raise AssertionError("loads() accepted a released memoryview")


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
