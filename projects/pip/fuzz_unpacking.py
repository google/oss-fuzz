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
"""Fuzz pip's archive extraction (pip._internal.utils.unpacking).

Builds zip and tar archives with crafted member names, symlinks and
hardlinks, extracts them with pip, and checks that nothing is written
outside the destination directory and that no extracted symlink
points outside it.
"""

import io
import os
import shutil
import sys
import tarfile
import tempfile
import zipfile

import atheris

with atheris.instrument_imports():
  from pip._internal.exceptions import InstallationError
  from pip._internal.utils import unpacking

# Path pieces that are likely to matter for traversal checks.
PIECES = ["a", "b", "pkg", "..", ".", "", "link", "a/b", "/", "\\", "dest"]
MAX_MEMBERS = 8


def make_path(fdp):
  """Build a member path from a few interesting pieces."""
  if fdp.ConsumeBool():
    return fdp.ConsumeUnicodeNoSurrogates(32)
  count = fdp.ConsumeIntInRange(1, 5)
  return "/".join(fdp.PickValueInList(PIECES) for _ in range(count))


def build_tar(fdp, path):
  with tarfile.open(path, "w") as tar:
    for _ in range(fdp.ConsumeIntInRange(1, MAX_MEMBERS)):
      info = tarfile.TarInfo(make_path(fdp))
      kind = fdp.ConsumeIntInRange(0, 3)
      data = b""
      if kind == 0:
        info.type = tarfile.REGTYPE
        data = fdp.ConsumeBytes(16)
      elif kind == 1:
        info.type = tarfile.DIRTYPE
      elif kind == 2:
        info.type = tarfile.SYMTYPE
        info.linkname = make_path(fdp)
      else:
        info.type = tarfile.LNKTYPE
        info.linkname = make_path(fdp)
      info.size = len(data)
      info.mode = fdp.ConsumeIntInRange(0, 0o7777)
      tar.addfile(info, io.BytesIO(data))


def build_zip(fdp, path):
  with zipfile.ZipFile(path, "w") as zf:
    for _ in range(fdp.ConsumeIntInRange(1, MAX_MEMBERS)):
      info = zipfile.ZipInfo(make_path(fdp))
      info.external_attr = fdp.ConsumeIntInRange(0, 0xFFFF) << 16
      zf.writestr(info, fdp.ConsumeBytes(16))


# The destination sits several levels below the sandbox root so that
# "../" escapes still land inside the sandbox, where they can be seen.
DEPTH = 6


def within(directory, path):
  """Containment check independent of pip's own is_within_directory."""
  directory = os.path.abspath(directory)
  path = os.path.abspath(path)
  return os.path.commonpath([directory, path]) == directory


def snapshot_outside(root, dest):
  """Return {relative path: (inode, size, mtime)} for root outside dest."""
  seen = {}
  for dirpath, dirnames, filenames in os.walk(root):
    if within(dest, dirpath):
      dirnames[:] = []
      continue
    for name in dirnames + filenames:
      full = os.path.join(dirpath, name)
      if not within(dest, full):
        st = os.lstat(full)
        seen[os.path.relpath(full, root)] = (
            st.st_ino, st.st_size, st.st_mtime_ns)
  return seen


def check_contained(root, dest, before):
  """Raise if extraction escaped `dest` (which lives inside `root`)."""
  after = snapshot_outside(root, dest)
  if after != before:
    changed = sorted(k for k in set(after) | set(before)
                     if after.get(k) != before.get(k))
    raise RuntimeError(f"Extraction changed files outside dest: {changed}")
  outside_inodes = {ino for ino, _, _ in before.values()}
  real_dest = os.path.realpath(dest)
  for dirpath, dirnames, filenames in os.walk(dest):
    for name in dirnames + filenames:
      full = os.path.join(dirpath, name)
      if os.path.islink(full):
        target = os.path.realpath(full)
        if not within(real_dest, target):
          raise RuntimeError(
              f"Symlink {full} points outside destination: {target}")
      elif os.lstat(full).st_ino in outside_inodes:
        raise RuntimeError(f"Hardlink {full} points outside destination")


def extract(mode, archive, dest, flatten):
  if mode == 0:
    unpacking.unzip_file(archive, dest, flatten=flatten)
  elif mode == 1:
    unpacking.untar_file(archive, dest)
  else:
    # Fallback used on Pythons without tarfile.data_filter.
    with tarfile.open(archive, "r", encoding="utf-8") as tar:
      leading = flatten and unpacking.has_leading_dir(
          m.name for m in tar.getmembers())
      unpacking._untar_without_filter(archive, dest, tar, leading)


def TestOneInput(data):
  fdp = atheris.FuzzedDataProvider(data)
  mode = fdp.ConsumeIntInRange(0, 2)
  flatten = fdp.ConsumeBool()

  root = tempfile.mkdtemp()
  try:
    archive = os.path.join(root, "archive")
    os.mkdir(archive)
    dest = os.path.join(root, *["d"] * DEPTH, "dest")
    os.makedirs(dest)
    if mode == 0:
      archive_path = os.path.join(archive, "x.zip")
      build_zip(fdp, archive_path)
    else:
      archive_path = os.path.join(archive, "x.tar")
      build_tar(fdp, archive_path)

    before = snapshot_outside(root, dest)
    try:
      extract(mode, archive_path, dest, flatten)
    except InstallationError:
      # pip rejected the archive; that is the expected outcome for
      # malicious members.
      pass
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile):
      # Members that clash on disk (a file and a directory with the
      # same name, names with NUL bytes, ...). Not a containment issue.
      pass
    except KeyError:
      # tarfile raises KeyError for a hardlink to a missing member.
      pass
    # Whatever happened, nothing may end up outside the destination.
    check_contained(root, dest, before)
  finally:
    shutil.rmtree(root, ignore_errors=True)


def main():
  atheris.Setup(sys.argv, TestOneInput)
  atheris.Fuzz()


if __name__ == "__main__":
  main()
