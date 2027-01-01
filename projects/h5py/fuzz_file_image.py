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
"""Fuzz reading HDF5 files with the h5py high-level API.

The input is either a raw file image, or a valid file built from the input
(see _fuzz_build.py) with a few fuzzer-chosen bytes overwritten, so damaged
headers, object headers, B-trees and heaps are reached from a well-formed
starting point. Every object in the file is then visited: groups are listed,
attributes read, and small slices of each dataset read with their dtypes and
dimension scales inspected.
"""

import io
import sys

import atheris
import numpy as np

with atheris.instrument_imports():
    import h5py

    from _fuzz_build import build_file, new_memory_file

_MAX_BYTES = 1 << 20


def _valid_image(fdp):
    buffer, f = new_memory_file()
    with f:
        build_file(fdp, f)
    image = bytearray(buffer.getvalue())
    for _ in range(fdp.ConsumeIntInRange(1, 8)):
        pos = fdp.ConsumeIntInRange(0, len(image) - 1)
        image[pos] = fdp.ConsumeIntInRange(0, 255)
    return bytes(image)


def _readable(dtype):
    """Variable-length data points into the global heap; a damaged heap can
    make reading it very slow, so only fixed-size values are read here.
    (fuzz_dataset.py reads variable-length data from valid files.)"""
    return not dtype.hasobject


def _small(shape, itemsize):
    """Whether reading ``shape`` items of ``itemsize`` bytes stays cheap.

    A damaged file can declare huge attributes or chunks, and HDF5 allocates
    the declared size before reading; such objects are only inspected.
    """
    shape = shape or ()
    return int(np.prod(shape, dtype=np.float64)) * max(itemsize, 1) <= _MAX_BYTES


def _visit(name, obj):
    for key in list(obj.attrs.keys())[:8]:
        attr = obj.attrs.get_id(key)
        if _readable(attr.dtype) and _small(attr.shape, attr.dtype.itemsize):
            obj.attrs[key]
    if isinstance(obj, h5py.Dataset):
        obj.dtype, obj.shape, obj.chunks, obj.compression
        itemsize = obj.dtype.itemsize
        if (_readable(obj.dtype) and _small(obj.chunks, itemsize)
                and _small(obj.shape[:1], itemsize)):
            if obj.size and obj.ndim:
                obj[tuple(slice(0, min(d, 4)) for d in obj.shape)]
            elif obj.shape == ():
                obj[()]
        for dim in obj.dims:
            list(dim.keys())
    elif isinstance(obj, h5py.Group):
        for key in list(obj)[:16]:
            obj.get(key, getlink=True)
    elif isinstance(obj, h5py.Datatype):
        obj.dtype


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    if fdp.ConsumeBool():
        image = _valid_image(fdp)
    else:
        image = fdp.ConsumeBytes(fdp.remaining_bytes())
    try:
        with h5py.File(io.BytesIO(image), "r") as f:
            f.visititems(_visit)
            f.attrs.keys()
    except (OSError, KeyError, ValueError, TypeError, RuntimeError, IndexError,
            NotImplementedError, UnicodeDecodeError, OverflowError,
            MemoryError, np.exceptions.DTypePromotionError):
        # HDF5 reports damaged files as OSError or KeyError; h5py raises the
        # others for objects it cannot represent.
        return


def main():
    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
