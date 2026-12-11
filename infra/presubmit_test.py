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
"""Tests for presubmit.py."""

import os
import tempfile
import unittest

import presubmit


class CheckLicenseTest(unittest.TestCase):
  """Tests for check_license."""

  def _check_license(self, contents):
    """Checks the license in a temporary Python file."""
    with tempfile.TemporaryDirectory() as temp_dir:
      path = os.path.join(temp_dir, 'example.py')
      with open(path, 'w', encoding='utf-8') as file_handle:
        file_handle.write(contents)
      self.assertTrue(os.path.isfile(path))
      return presubmit.check_license([path])

  def test_http_license_url(self):
    """Accepts the Apache license URL with HTTP."""
    self.assertTrue(
        self._check_license('http://www.apache.org/licenses/LICENSE-2.0'))

  def test_https_license_url(self):
    """Accepts the Apache license URL with HTTPS."""
    self.assertTrue(
        self._check_license('https://www.apache.org/licenses/LICENSE-2.0'))

  def test_missing_license_header(self):
    """Rejects a file without an Apache license URL."""
    self.assertFalse(self._check_license('No license header.'))

  def test_lookalike_license_url(self):
    """Rejects an Apache license path on a different host."""
    self.assertFalse(
        self._check_license('https://example.com/licenses/LICENSE-2.0'))


if __name__ == '__main__':
  unittest.main()
