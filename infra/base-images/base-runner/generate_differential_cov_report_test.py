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
"""Tests for differential coverage report selection."""
import os
import tempfile
import unittest
from unittest import mock

import generate_differential_cov_report


class DifferentialCoverageReportTest(unittest.TestCase):
  """Check that fuzzer names ending in 'merged' are not special-cased."""

  def test_unmerged_fuzzer_uses_single_object_report(self):
    """Only the exact merged.profdata basename uses the merged branch."""

    class Difference:

      def to_string(self):
        return "difference"

    def convert(path):
      return path + ".txt"

    def convert_back(path):
      return path.replace('.txt', '').replace('.profdata', '') + '.profdata'

    with tempfile.TemporaryDirectory() as output, mock.patch.object(
        generate_differential_cov_report,
        'convert_profdata_to_text',
        side_effect=convert), mock.patch.object(
            generate_differential_cov_report,
            'get_difference',
            return_value=Difference()), mock.patch.object(
                generate_differential_cov_report,
                'convert_text_profdata_to_bin',
                side_effect=convert_back), mock.patch.object(
                    generate_differential_cov_report,
                    'generate_html_report') as report:
      generate_differential_cov_report.generate_differential_cov_reports(
          ['/dumps/unmerged.profdata', '/dumps/other.profdata'],
          ['/baseline/unmerged.profdata', '/baseline/other.profdata'], output)

    calls = {
        os.path.basename(call.args[0]): call.args
        for call in report.call_args_list
    }
    self.assertEqual(calls['unmerged.profdata'][1], ['unmerged'])
    self.assertEqual(calls['other.profdata'][1], ['other'])


if __name__ == '__main__':
  unittest.main()
