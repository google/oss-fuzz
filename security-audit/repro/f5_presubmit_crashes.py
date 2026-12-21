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
"""F5: presubmit.ProjectYamlChecker crashes (uncaught exception) instead of
reporting a validation error on several malformed-but-parseable project.yaml
files. Also shows validation gaps (accepted when it should be rejected)."""
import os as _os

ROOT = _os.path.abspath(_os.path.join(_os.path.dirname(__file__), '..', '..'))
import contextlib, io, os, sys, tempfile, traceback

sys.path.insert(0, ROOT + '/infra')
import presubmit

BASE = 'homepage: "h"\nlanguage: c\nprimary_contact: "a@b.c"\nmain_repo: "https://x.y/z"\n'
CASES = {
    'empty file': '',
    'top-level list': '- a\n',
    'null sanitizers': BASE + 'sanitizers:\n',
    'empty-dict sanitizer': BASE + 'sanitizers:\n  - {}\n',
    'null auto_ccs entry': BASE + 'auto_ccs:\n  -\n',
    'int auto_ccs entry': BASE + 'auto_ccs:\n  - 5\n',
    'int primary_contact': BASE.replace('"a@b.c"', '5'),
    # validation gaps (no crash, but accepted):
    'string sanitizers (gap?)': BASE + 'sanitizers: address\n',
    'vendor_ccs string (gap)': BASE + 'vendor_ccs: "x@y.z, p@q.r"\n',
    'vendor_ccs not an email (gap)': BASE + 'vendor_ccs:\n  - not-an-email\n',
    'disabled: "false" skips checks': 'disabled: "false"\nbogus_section: 1\n',
}
with tempfile.TemporaryDirectory() as d:
  os.makedirs(os.path.join(d, 'projects', 'proj'))
  path = os.path.join(d, 'projects', 'proj', 'project.yaml')
  for name, text in CASES.items():
    open(path, 'w').write(text)
    out = io.StringIO()
    try:
      with contextlib.redirect_stdout(out):
        ok = presubmit.ProjectYamlChecker(path).do_checks()
      print(f'{name:34s} -> do_checks()={ok}  {out.getvalue().strip()[:70]!r}')
    except Exception as e:
      f = traceback.extract_tb(e.__traceback__)[-1]
      print(
          f'{name:34s} -> CRASH {type(e).__name__}: {e} @ presubmit.py:{f.lineno}'
      )
