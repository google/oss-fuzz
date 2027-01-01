#!/bin/bash -eu
# Copyright 2023 Google Inc.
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

# Fuzz Keras from this checkout with its numpy backend. Importing that backend
# needs jax and scipy, which install from wheels.
export ORIG_CFLAGS="$CFLAGS"
export ORIG_CXXFLAGS="$CXXFLAGS"
export CFLAGS=""
export CXXFLAGS=""
python3 -m pip install numpy scipy h5py jax
export CFLAGS=$ORIG_CFLAGS
export CXXFLAGS=$ORIG_CXXFLAGS
python3 -m pip install .

# PyInstaller does not find these NumPy and SciPy modules on its own, and the
# targets cannot start without them.
for fuzzer in $SRC/fuzz_*.py; do
  compile_python_fuzzer "$fuzzer" \
    --hidden-import=numpy._core._exceptions --hidden-import=scipy._cyutility
done

# Generate seed corpora from a small saved model and serialized configs.
KERAS_BACKEND=numpy python3 - <<'PY'
import keras
model = keras.Sequential(
    [keras.Input((4,)), keras.layers.Dense(3, activation="relu"), keras.layers.Dense(2)]
)
model.save("/tmp/seed.keras")
model.save("/tmp/seed.h5")

# Serialized layer, initializer, optimizer and loss configs seed the
# deserialization target.
import json
import os

os.makedirs("/tmp/serialization_seeds", exist_ok=True)
objects = list(model.layers) + [
    keras.layers.Conv2D(2, 3),
    keras.layers.LSTM(2),
    keras.initializers.GlorotUniform(),
    keras.optimizers.Adam(),
    keras.losses.MeanSquaredError(),
]
for i, obj in enumerate(objects):
    config = keras.saving.serialize_keras_object(obj)
    with open(f"/tmp/serialization_seeds/seed_{i}.json", "w") as f:
        json.dump(config, f)
PY
zip -j $OUT/fuzz_model_seed_corpus.zip $SRC/hdf5-files/basic-model.h5 /tmp/seed.h5
zip -j $OUT/fuzz_keras_archive_seed_corpus.zip /tmp/seed.keras
zip -j $OUT/fuzz_serialization_seed_corpus.zip /tmp/serialization_seeds/*.json
