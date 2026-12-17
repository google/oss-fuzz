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
