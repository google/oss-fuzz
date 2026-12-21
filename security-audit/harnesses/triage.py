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
"""Bucket exceptions by (type, innermost infra frame) and save one input each."""
import hashlib, os, sys, traceback

SEEN = {}


def record(exc, data, outdir):
  tb = traceback.extract_tb(exc.__traceback__)
  frames = [f for f in tb if '/oss-fuzz/infra/' in f.filename] or tb
  f = frames[-1]
  sig = (type(exc).__name__, os.path.basename(f.filename), f.lineno)
  if sig not in SEEN:
    SEEN[sig] = data
    os.makedirs(outdir, exist_ok=True)
    name = f'{sig[0]}-{sig[1]}-{sig[2]}-' + hashlib.sha1(data).hexdigest()[:8]
    open(os.path.join(outdir, name), 'wb').write(data)
    sys.stderr.write(f'\n[NEW BUCKET] {sig} {exc!r:.120}\n')
    sys.stderr.flush()
