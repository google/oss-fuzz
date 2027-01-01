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
"""Build in-memory HDF5 files from fuzzer input.

Shared by the fuzz targets in this directory. Shapes are kept small so that a
run stays cheap.
"""

import io

import numpy as np

import h5py

MAX_RANK = 3
MAX_DIM = 5

_NUMERIC = (
    "<i1", "<i2", "<i4", "<i8", ">i4", "<u1", "<u2", "<u4", "<u8",
    "<f2", "<f4", "<f8", ">f8", "<c8", "<c16", "?",
)


def make_shape(fdp, min_rank=0):
    rank = fdp.ConsumeIntInRange(min_rank, MAX_RANK)
    return tuple(fdp.ConsumeIntInRange(0, MAX_DIM) for _ in range(rank))


def make_dtype(fdp):
    """Return a NumPy dtype, possibly carrying h5py metadata."""
    choice = fdp.ConsumeIntInRange(0, 9)
    if choice <= 3:
        return np.dtype(_NUMERIC[fdp.ConsumeIntInRange(0, len(_NUMERIC) - 1)])
    if choice == 4:
        return np.dtype("S%d" % fdp.ConsumeIntInRange(1, 8))
    if choice == 5:
        return h5py.string_dtype(("utf-8", "ascii")[fdp.ConsumeIntInRange(0, 1)])
    if choice == 6:
        return h5py.vlen_dtype(np.dtype("<i4"))
    if choice == 7:
        return h5py.enum_dtype({"RED": 0, "GREEN": 1, "BLUE": 42}, basetype="i1")
    if choice == 8:
        return np.dtype([("a", "<i4"), ("b", "<f8"), ("c", "S3")])
    return np.dtype("V%d" % fdp.ConsumeIntInRange(1, 6))


def make_data(fdp, dtype, shape):
    """Return an array of ``dtype`` and ``shape`` filled from fuzzer input."""
    size = int(np.prod(shape, dtype=np.int64))
    if h5py.check_string_dtype(dtype) is not None:
        # HDF5 variable-length strings cannot hold NUL characters.
        values = [fdp.ConsumeUnicodeNoSurrogates(6).replace("\0", "")
                  for _ in range(size)]
        if h5py.check_string_dtype(dtype).encoding == "ascii":
            values = [v.encode("ascii", "replace") for v in values]
        array = np.empty(size, dtype=dtype)
        array[:] = values
        return array.reshape(shape)
    if h5py.check_vlen_dtype(dtype) is not None:
        array = np.empty(size, dtype=dtype)
        for i in range(size):
            array[i] = np.arange(fdp.ConsumeIntInRange(0, 4), dtype="<i4")
        return array.reshape(shape)
    raw = fdp.ConsumeBytes(size * dtype.itemsize).ljust(size * dtype.itemsize, b"\0")
    if dtype.kind == "b":
        # Only 0 and 1 are valid bool bytes.
        return (np.frombuffer(raw, dtype="u1").reshape(shape) & 1).astype(bool)
    array = np.frombuffer(raw, dtype=dtype).reshape(shape).copy()
    if h5py.check_enum_dtype(dtype) is not None:
        array = np.array([0, 1, 42], dtype="i1")[array.astype("u1") % 3].astype(dtype)
    return array


def build_file(fdp, f):
    """Populate the open h5py.File ``f`` from fuzzer input.

    Returns a list of (path, data) for the datasets written in full.
    """
    written = []
    groups = [f]
    for i in range(fdp.ConsumeIntInRange(1, 6)):
        parent = groups[fdp.ConsumeIntInRange(0, len(groups) - 1)]
        kind = fdp.ConsumeIntInRange(0, 4)
        name = "n%d" % i
        if kind == 0:
            groups.append(parent.create_group(name, track_order=fdp.ConsumeBool()))
            continue
        if kind == 1 and written:
            target = written[fdp.ConsumeIntInRange(0, len(written) - 1)][0]
            if fdp.ConsumeBool():
                parent[name] = h5py.SoftLink(target)
            else:
                parent[name] = f[target]
            continue
        dtype = make_dtype(fdp)
        shape = make_shape(fdp)
        data = make_data(fdp, dtype, shape)
        kwargs = {}
        if shape and fdp.ConsumeBool():
            kwargs["chunks"] = tuple(max(1, d) for d in shape)
            kwargs["maxshape"] = tuple(None for _ in shape)
            filters = fdp.ConsumeIntInRange(0, 3)
            if filters == 1 and dtype.kind in "iufb":
                kwargs["compression"] = "gzip"
                kwargs["compression_opts"] = fdp.ConsumeIntInRange(0, 9)
            elif filters == 2 and dtype.kind in "iuf":
                kwargs["compression"] = "lzf"
            elif filters == 3 and dtype.kind in "iufb":
                kwargs["shuffle"] = True
                kwargs["fletcher32"] = fdp.ConsumeBool()
            if (dtype.kind in "iu" and h5py.check_enum_dtype(dtype) is None
                    and not kwargs.get("fletcher32") and fdp.ConsumeBool()):
                kwargs["scaleoffset"] = 0
        ds = parent.create_dataset(name, data=data, **kwargs)
        for a in range(fdp.ConsumeIntInRange(0, 2)):
            adtype = make_dtype(fdp)
            ds.attrs["a%d" % a] = make_data(fdp, adtype, make_shape(fdp))
        written.append((ds.name, data))
    return written


def new_memory_file():
    buffer = io.BytesIO()
    return buffer, h5py.File(buffer, "w")
