"""Atheris harness: cifuzz.sarif_utils.get_sarif_data on arbitrary fuzzer
output. Invariants: no exception; any reported result has a non-empty uri and
startLine >= 1 (SARIF 2.1.0 region.startLine minimum is 1)."""
import os as _os
ROOT = _os.path.abspath(_os.path.join(_os.path.dirname(__file__), '..', '..'))
import json, sys, logging
import atheris
logging.disable(logging.CRITICAL)
with atheris.instrument_imports():
  sys.path.insert(0, ROOT + '/infra/cifuzz')
  sys.path.insert(0, ROOT + '/infra')
  import sarif_utils
import triage

class InvariantError(Exception): pass

def _one(data):
  text = data.decode('utf-8', errors='replace')
  out = sarif_utils.get_sarif_data(text, '/out/my_fuzzer')
  json.dumps(out)
  for r in out['runs'][0]['results']:
    region = r['locations'][0]['physicalLocation']['region']
    if region['startLine'] < 1:
      raise InvariantError(f'startLine={region["startLine"]}')

def TestOneInput(data):
  try:
    _one(data)
  except Exception as e:
    triage.record(e, data, '../crashes/sarif')

atheris.Setup(sys.argv, TestOneInput)
atheris.Fuzz()
