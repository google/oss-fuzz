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
"""Fuzz the h5py high-level API on in-memory files.

Builds groups, datasets (numeric, fixed and variable-length strings,
variable-length, enum, compound and opaque types; chunked, resizable and
filtered) and attributes from fuzzer input, then applies fuzzer-chosen
selections, writes, resizes, copies, moves and deletions while keeping a NumPy
model of each dataset, and finally reopens the file image and compares every
dataset with its model.
"""

import io
import sys

import atheris
import numpy as np

with atheris.instrument_imports():
    import h5py

    from _fuzz_build import build_file, make_data, new_memory_file


def _index(fdp, shape):
    """Return an index tuple valid for ``shape``."""
    index = []
    for dim in shape:
        kind = fdp.ConsumeIntInRange(0, 3)
        if dim == 0 or kind == 0:
            index.append(slice(None))
        elif kind == 1:
            index.append(fdp.ConsumeIntInRange(0, dim - 1))
        elif kind == 2:
            start = fdp.ConsumeIntInRange(0, dim)
            stop = fdp.ConsumeIntInRange(start, dim)
            index.append(slice(start, stop, fdp.ConsumeIntInRange(1, 3)))
        else:
            # h5py accepts one increasing list of indices per selection.
            index.append(sorted({fdp.ConsumeIntInRange(0, dim - 1)
                                 for _ in range(fdp.ConsumeIntInRange(1, 3))}))
    lists = [i for i, item in enumerate(index) if isinstance(item, list)]
    for i in lists[1:]:
        index[i] = slice(None)
    if lists:
        # NumPy moves the dimensions of separated integer and list indices to
        # the front; h5py keeps them in place, so avoid mixing the two.
        index = [slice(i, i + 1) if isinstance(i, int) else i for i in index]
    return tuple(index)


def _text(value):
    """Strings may come back as bytes; compare both as bytes."""
    return value.encode("utf-8") if isinstance(value, str) else value


def _same(expected, actual):
    expected = np.asarray(expected)
    if expected.shape == () and expected.dtype.kind == "O":
        # Reading a scalar variable-length dataset returns the element itself.
        expected = expected.item()
        if isinstance(expected, np.ndarray):
            assert np.array_equal(expected, actual), (expected, actual)
            return
        expected = np.asarray(expected)
    actual = np.asarray(actual)
    assert expected.shape == actual.shape, (expected.shape, actual.shape)
    if expected.dtype.kind in "OSU" or actual.dtype.kind in "OSU":
        for x, y in zip(expected.ravel(), actual.ravel()):
            if isinstance(x, np.ndarray) or isinstance(y, np.ndarray):
                assert np.array_equal(x, y)
            else:
                assert _text(x) == _text(y), (x, y)
        return
    assert expected.tobytes() == actual.astype(expected.dtype).tobytes()


def _operate(fdp, f, model):
    paths = list(model)
    if not paths:
        return
    path = paths[fdp.ConsumeIntInRange(0, len(paths) - 1)]
    ds = f[path]
    data = model[path]
    op = fdp.ConsumeIntInRange(0, 6)
    if op == 0 and data.ndim:
        index = _index(fdp, data.shape)
        _same(data[index], ds[index])
    elif op == 1 and data.ndim and data.size:
        if (h5py.check_vlen_dtype(data.dtype) is not None
                and h5py.check_string_dtype(data.dtype) is None):
            # Partial writes of variable-length sequences are left to the
            # whole-dataset writes in build_file.
            return
        index = _index(fdp, data.shape)
        selected = data[index]
        shape = selected.shape if isinstance(selected, np.ndarray) else ()
        if not shape or not int(np.prod(shape)):
            # Skip empty selections, and single elements of object datasets,
            # which h5py would try to broadcast.
            return
        values = make_data(fdp, data.dtype, shape)
        try:
            ds[index] = values
        except TypeError:
            # h5py does not broadcast writes to point (list) selections.
            if any(isinstance(item, list) for item in index):
                return
            raise
        data[index] = values
    elif op == 2 and ds.maxshape and all(m is None for m in ds.maxshape):
        axis = fdp.ConsumeIntInRange(0, data.ndim - 1)
        size = fdp.ConsumeIntInRange(0, 6)
        ds.resize(size, axis=axis)
        new_shape = list(data.shape)
        new_shape[axis] = size
        keep = tuple(slice(0, min(a, b)) for a, b in zip(data.shape, new_shape))
        if data.dtype.hasobject:
            # New variable-length elements are empty rather than zero; check
            # the kept part and take the rest from the file.
            _same(data[keep], ds[keep])
            model[path] = np.array(ds[()], copy=True)
            return
        fill = np.zeros(new_shape, dtype=data.dtype)
        fill[keep] = data[keep]
        model[path] = fill
    elif op == 3 and data.dtype.kind in "iuf" and data.ndim and data.size:
        mask = make_data(fdp, np.dtype("?"), data.shape)
        _same(data[mask], ds[mask])
    elif op == 4:
        list(ds.iter_chunks()) if ds.chunks else None
        ds.id.get_storage_size()
        repr(ds)
        if data.dtype.names:
            _same(data["a"], ds.fields("a")[()])
        if h5py.check_string_dtype(ds.dtype) is not None and data.ndim:
            ds.asstr()[()]
    elif op == 5:
        new = "copy_of_%d" % len(model)
        f.copy(f[path], new)
        model[f[new].name] = data.copy()
    else:
        list(f.keys())
        f.visititems(lambda name, obj: None)
        len(f[path].attrs)
        for key, value in f[path].attrs.items():
            pass


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    buffer, f = new_memory_file()
    with f:
        written = build_file(fdp, f)
        model = {path: np.array(array, copy=True) for path, array in written}
        for _ in range(fdp.ConsumeIntInRange(0, 6)):
            _operate(fdp, f, model)
    with h5py.File(io.BytesIO(buffer.getvalue()), "r") as reopened:
        for path, expected in model.items():
            _same(expected, reopened[path][()])


def main():
    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
