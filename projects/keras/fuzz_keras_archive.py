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
"""Fuzz keras.models.load_model on .keras archives with safe_mode enabled.

A .keras file is a zip archive holding config.json, metadata.json and
model.weights.h5. The fuzzer either supplies the archive bytes directly, or
keeps the weights of a valid seed model and replaces or mutates its config
and metadata, so the config parsing and deserialization paths behind
safe_mode are reached with well-formed archives.
"""

import io
import json
import os
import sys
import tempfile
import zipfile

import atheris

os.environ.setdefault("KERAS_BACKEND", "numpy")

with atheris.instrument_imports():
    import keras

_DIR = tempfile.mkdtemp()
_PATH = os.path.join(_DIR, "model.keras")
_LAYERS = ("Dense", "Dropout", "ReLU", "Flatten", "Reshape", "Activation",
           "Lambda", "Normalization", "Embedding", "LayerNormalization")


def _seed_members():
    model = keras.Sequential(
        [keras.Input((4,)), keras.layers.Dense(3, activation="relu"),
         keras.layers.Dense(2)]
    )
    seed = os.path.join(_DIR, "seed.keras")
    model.save(seed)
    with zipfile.ZipFile(seed) as zf:
        return {name: zf.read(name) for name in zf.namelist()}


_SEED = _seed_members()


def _mutate_config(fdp, config):
    """Change one fuzzer-chosen part of a seed config."""
    layers = config["config"]["layers"]
    layer = layers[fdp.ConsumeIntInRange(0, len(layers) - 1)]
    choice = fdp.ConsumeIntInRange(0, 3)
    if choice == 0:
        layer["class_name"] = _LAYERS[fdp.ConsumeIntInRange(0, len(_LAYERS) - 1)]
    elif choice == 1:
        layer["module"] = fdp.ConsumeUnicodeNoSurrogates(16)
    elif choice == 2:
        key = fdp.ConsumeUnicodeNoSurrogates(8) or "units"
        layer.setdefault("config", {})[key] = json.loads(
            json.dumps(fdp.ConsumeIntInRange(-4, 64))
        )
    else:
        try:
            layer["config"] = json.loads(fdp.ConsumeUnicodeNoSurrogates(256))
        except ValueError:
            pass
    return config


def _build_archive(fdp):
    members = dict(_SEED)
    mode = fdp.ConsumeIntInRange(0, 2)
    if mode == 0:
        members["config.json"] = json.dumps(
            _mutate_config(fdp, json.loads(members["config.json"]))
        ).encode()
    elif mode == 1:
        members["config.json"] = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 4096))
    else:
        members["metadata.json"] = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 512))
    if fdp.ConsumeBool():
        members.pop("model.weights.h5", None)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in members.items():
            zf.writestr(name, content)
    return buf.getvalue()


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    if fdp.ConsumeBool():
        archive = _build_archive(fdp)
    else:
        archive = fdp.ConsumeBytes(fdp.remaining_bytes())
    with open(_PATH, "wb") as f:
        f.write(archive)
    try:
        model = keras.models.load_model(
            _PATH, safe_mode=True, compile=fdp.ConsumeBool()
        )
    except Exception:
        # Malformed archives are rejected with ordinary exceptions; a report
        # means a hang, an out-of-memory condition or an interpreter fault.
        return
    _check_safe_mode(model)


def _check_safe_mode(model):
    """safe_mode must refuse to rebuild Python lambdas from their bytecode."""
    for layer in getattr(model, "_flatten_layers", lambda: [])():
        if isinstance(layer, keras.layers.Lambda):
            function = getattr(layer, "function", None)
            if getattr(function, "__name__", None) == "<lambda>":
                raise RuntimeError("Lambda bytecode loaded with safe_mode=True")


def main():
    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
