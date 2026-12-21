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
"""Atheris harness for pr_helper's untrusted-input parsers.
Invariants checked:
  * _parse_project_yaml never raises and returns a dict.
  * is_known_contributor never raises on a parsed project.yaml.
  * _sanitize_repo_url never raises; result is None or a single-line string
    starting with an allowed scheme / git@.
  * _extract_project_path never raises; result is None or projects/<valid>."""
import os as _os

ROOT = _os.path.abspath(_os.path.join(_os.path.dirname(__file__), '..', '..'))
import sys
import atheris
with atheris.instrument_imports():
  sys.path.insert(0, ROOT + '/infra')
  import pr_helper
  import triage


def TestOneInput(data):
  try:
    _one(data)
  except Exception as e:
    triage.record(e, data, '../crashes/pr_helper')


def _one(data):
  fdp = atheris.FuzzedDataProvider(data)
  choice = fdp.ConsumeIntInRange(0, 2)
  if choice == 0:
    email = fdp.ConsumeUnicodeNoSurrogates(20)
    parsed = pr_helper._parse_project_yaml(
        fdp.ConsumeBytes(fdp.remaining_bytes()))
    assert isinstance(parsed, dict)
    pr_helper.is_known_contributor(parsed, email or 'x@y.z')
  elif choice == 1:
    url = fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes())
    out = pr_helper._sanitize_repo_url(url)
    if out is not None:
      assert isinstance(out, str) and '\n' not in out and '\r' not in out, out
      assert out.startswith(('https://', 'http://', 'git://', 'git@')), out
  else:
    path = fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes())
    out = pr_helper._extract_project_path(path)
    if out is not None:
      name = out.split('/', 1)[1]
      assert pr_helper.VALID_PROJECT_NAME_REGEX.fullmatch(name), out


atheris.Setup(sys.argv, TestOneInput)
atheris.Fuzz()
