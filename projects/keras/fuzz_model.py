#!/usr/bin/python3
# Copyright 2023 Google LLC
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
"""Fuzz keras.models.load_model on legacy HDF5 (.h5) model files."""

import os
import sys
import tempfile

import atheris

os.environ.setdefault("KERAS_BACKEND", "numpy")

with atheris.instrument_imports():
    import keras

_PATH = os.path.join(tempfile.mkdtemp(), "model.h5")


def TestOneInput(data):
    with open(_PATH, "wb") as f:
        f.write(data)
    try:
        keras.models.load_model(_PATH, safe_mode=True)
    except Exception:
        # Malformed files are rejected with ordinary exceptions; a report
        # means a hang, an out-of-memory condition or an interpreter fault.
        return


def main():
    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
