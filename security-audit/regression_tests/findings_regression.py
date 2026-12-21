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
"""Regression tests for audit findings F1-F6. Each encodes the EXPECTED
behaviour, so each fails against the audited commit (660b8f3) and should pass
once fixed. Suitable to fold into infra/*_test.py upstream."""
import os as _os

ROOT = _os.path.abspath(_os.path.join(_os.path.dirname(__file__), '..', '..'))
import contextlib, io, logging, os, sys, tempfile
from unittest import mock
import pytest

INFRA = ROOT + '/infra'
sys.path[:0] = [INFRA, os.path.join(INFRA, 'cifuzz')]
import pr_helper, presubmit, helper, sarif_utils
from filestore import github_actions
from filestore.github_actions import github_api

BASE = ('homepage: "h"\nlanguage: c\nprimary_contact: "owner@example.org"\n'
        'main_repo: "https://github.com/e/e"\n')


# F1
def test_f1_null_vendor_ccs_does_not_crash():
  content = pr_helper._parse_project_yaml((BASE + 'vendor_ccs:\n').encode())
  assert pr_helper.is_known_contributor(content, 'x@example.com') is False


# F2
@pytest.mark.parametrize('email', ['e@example.com', '@', 'a'])
def test_f2_string_vendor_ccs_is_not_substring_matched(email):
  content = pr_helper._parse_project_yaml(
      (BASE + 'vendor_ccs: "alice@example.com"\n').encode())
  assert pr_helper.is_known_contributor(content, email) is False


def _check(text):
  with tempfile.TemporaryDirectory() as d:
    os.makedirs(os.path.join(d, 'projects', 'p'))
    path = os.path.join(d, 'projects', 'p', 'project.yaml')
    open(path, 'w').write(text)
    with contextlib.redirect_stdout(io.StringIO()):
      return presubmit.ProjectYamlChecker(path).do_checks()


def test_f2_presubmit_rejects_non_list_vendor_ccs():
  assert _check(BASE + 'vendor_ccs: "x@y.z"\n') is False


# F5
@pytest.mark.parametrize('text', [
    '', '- a\n', BASE + 'sanitizers:\n', BASE + 'sanitizers:\n  - {}\n',
    BASE + 'auto_ccs:\n  -\n', BASE + 'auto_ccs:\n  - 5\n',
    BASE.replace('"owner@example.org"', '5')
])
def test_f5_presubmit_reports_error_instead_of_crashing(text):
  assert _check(text) is False  # must return False, not raise


# F3
def test_f3_artifact_from_fork_run_is_not_selected():
  arts = [{
      'name': 'n',
      'expired': False,
      'id': 2,
      'workflow_run': {
          'repository_id': 1,
          'head_repository_id': 2
      }
  }, {
      'name': 'n',
      'expired': False,
      'id': 1,
      'workflow_run': {
          'repository_id': 1,
          'head_repository_id': 1
      }
  }]
  found = github_api.find_artifact('n', arts)
  assert found is None or found['id'] == 1


# F4
@pytest.mark.parametrize('line,expected', [('WORKDIR ${SRC}/poi', '/src/poi'),
                                           ('WORKDIR $SRC/poi', '/src/poi'),
                                           ('workdir $SRC/poi', '/src/poi')])
def test_f4_workdir_variable_forms(line, expected):
  assert helper.workdir_from_lines([line]) == expected


# F6
def test_f6_sarif_start_line_is_at_least_one():
  logging.disable(logging.CRITICAL)
  trace = ('==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 '
           'at pc 0x1 bp 0x2 sp 0x3\nREAD of size 1 at 0x1 thread T0\n'
           '    #0 0x55 in parse_header /src/proj/a.c:0:7\n'
           '    #1 0x56 in LLVMFuzzerTestOneInput /src/proj/f.c:10:3\n')
  data = sarif_utils.get_sarif_data(trace, '/out/f')
  for r in data['runs'][0]['results']:
    assert r['locations'][0]['physicalLocation']['region']['startLine'] >= 1
