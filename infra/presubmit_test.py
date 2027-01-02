#!/usr/bin/env python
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
#
################################################################################
"""Tests for presubmit.py."""
import contextlib
import io
import os
import shutil
import tempfile
import unittest

import presubmit

VALID_PROJECT_YAML = '''homepage: "https://example.com"
language: c
primary_contact: "owner@example.com"
main_repo: "https://github.com/example/example"
'''


class ProjectYamlCheckerTest(unittest.TestCase):
  """Tests for ProjectYamlChecker."""

  def setUp(self):
    temp_dir = tempfile.mkdtemp()
    self.addCleanup(shutil.rmtree, temp_dir)
    project_dir = os.path.join(temp_dir, 'projects', 'example')
    os.makedirs(project_dir)
    self.project_yaml = os.path.join(project_dir, 'project.yaml')

  def _check(self, content):
    """Writes |content| as project.yaml and returns do_checks() result."""
    with open(self.project_yaml, 'w', encoding='utf-8') as file_handle:
      file_handle.write(content)
    with contextlib.redirect_stdout(io.StringIO()):
      return presubmit.ProjectYamlChecker(self.project_yaml).do_checks()

  def test_valid(self):
    """A minimal valid project.yaml passes."""
    self.assertTrue(self._check(VALID_PROJECT_YAML))

  def test_malformed_files_are_errors(self):
    """Malformed files are reported as errors rather than raising."""
    for content in (
        '',
        '- a\n',
        'key: [unclosed\n',
        VALID_PROJECT_YAML + 'sanitizers:\n',
        VALID_PROJECT_YAML + 'sanitizers: address\n',
        VALID_PROJECT_YAML + 'sanitizers:\n  - {}\n',
        VALID_PROJECT_YAML + 'auto_ccs:\n  -\n',
        VALID_PROJECT_YAML + 'auto_ccs:\n  - 5\n',
        VALID_PROJECT_YAML.replace('"owner@example.com"', '5'),
    ):
      with self.subTest(content=content):
        self.assertFalse(self._check(content))

  def test_experimental_sanitizer(self):
    """The experimental flag form of a sanitizer is allowed."""
    self.assertTrue(
        self._check(VALID_PROJECT_YAML +
                    'sanitizers:\n  - address\n  - memory:\n'
                    '      experimental: true\n'))

  def test_vendor_ccs(self):
    """vendor_ccs must be null or a list of email addresses."""
    self.assertTrue(self._check(VALID_PROJECT_YAML + 'vendor_ccs:\n'))
    self.assertTrue(
        self._check(VALID_PROJECT_YAML + 'vendor_ccs:\n  - a@example.com\n'))
    self.assertFalse(
        self._check(VALID_PROJECT_YAML +
                    'vendor_ccs: "a@example.com, b@example.com"\n'))
    self.assertFalse(
        self._check(VALID_PROJECT_YAML + 'vendor_ccs:\n  - not-an-email\n'))

  def test_disabled(self):
    """Only a boolean true disables the checks."""
    self.assertTrue(self._check('disabled: true\nbogus_section: 1\n'))
    self.assertFalse(self._check('disabled: "false"\nbogus_section: 1\n'))
    self.assertFalse(self._check(VALID_PROJECT_YAML + 'disabled: "yes"\n'))
    self.assertTrue(self._check(VALID_PROJECT_YAML + 'disabled: false\n'))


if __name__ == '__main__':
  unittest.main()
