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
"""Atheris harness: presubmit.ProjectYamlChecker on arbitrary project.yaml.
A YAML syntax error is an acceptable rejection; any other exception escaping
do_checks() is a crash of the presubmit tool (it should report an error)."""
import os as _os

ROOT = _os.path.abspath(_os.path.join(_os.path.dirname(__file__), '..', '..'))
import os, sys, tempfile
import atheris
with atheris.instrument_imports():
  sys.path.insert(0, ROOT + '/infra')
  import presubmit
  import yaml
  import triage

TMP = tempfile.mkdtemp()
os.makedirs(os.path.join(TMP, 'projects', 'proj'))
PATH = os.path.join(TMP, 'projects', 'proj', 'project.yaml')


def TestOneInput(data):
  with open(PATH, 'wb') as f:
    f.write(data)
  try:
    checker = presubmit.ProjectYamlChecker(PATH)
  except (yaml.YAMLError, UnicodeDecodeError, RecursionError):
    return
  import contextlib, io
  try:
    with contextlib.redirect_stdout(io.StringIO()):
      checker.do_checks()
  except Exception as e:  # triage mode
    triage.record(e, data, '../crashes/presubmit')


atheris.Setup(sys.argv, TestOneInput)
atheris.Fuzz()
