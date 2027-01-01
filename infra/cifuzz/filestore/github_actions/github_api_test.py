# Copyright 2021 Google LLC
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
"""Tests for github_api."""
import os
import sys
import unittest
from unittest import mock

# pylint: disable=wrong-import-position,import-error
sys.path.append(
    os.path.abspath(
        os.path.join(os.path.dirname(__file__), os.path.pardir, os.path.pardir,
                     os.path.pardir)))

from filestore.github_actions import github_api
import test_helpers


class GetHttpAuthHeaders(unittest.TestCase):
  """Tests for get_http_auth_headers."""

  def test_get_http_auth_headers(self):
    """Tests that get_http_auth_headers returns the correct result."""
    token = 'example githubtoken'
    run_config = test_helpers.create_run_config(token=token)
    expected_headers = {
        'Authorization': f'token {token}',
        'Accept': 'application/vnd.github.v3+json',
    }
    self.assertEqual(expected_headers,
                     github_api.get_http_auth_headers(run_config))


def _make_response(total_count, names):
  """Returns a mock artifacts list response with artifacts named |names|."""
  response = mock.MagicMock()
  response.status_code = 200
  response.json.return_value = {
      'total_count': total_count,
      'artifacts': [{
          'name': name
      } for name in names],
  }
  return response


class GetItemsTest(unittest.TestCase):
  """Tests for _get_items."""

  @mock.patch('filestore.github_actions.github_api._do_get_request')
  def test_reads_all_pages(self, mock_get):
    """Tests that items from every page are yielded."""
    mock_get.side_effect = [
        _make_response(3, ['a', 'b']),
        _make_response(3, ['c']),
    ]
    items = list(github_api._get_items('url', {}))  # pylint: disable=protected-access
    self.assertEqual(['a', 'b', 'c'], [item['name'] for item in items])
    self.assertEqual(2, mock_get.call_count)

  @mock.patch('filestore.github_actions.github_api._do_get_request')
  def test_stops_at_empty_page(self, mock_get):
    """Tests that reading stops at the first empty page, even when the list is
    shorter than the total_count reported by the first page (for example
    because artifacts expired while it was being read)."""
    pages = [
        _make_response(5, ['a', 'b']),
        _make_response(5, []),
    ]
    # Any further request would also get an empty page.
    mock_get.side_effect = pages + [_make_response(5, [])] * 10
    items = list(github_api._get_items('url', {}))  # pylint: disable=protected-access
    self.assertEqual(['a', 'b'], [item['name'] for item in items])
    self.assertEqual(len(pages), mock_get.call_count)
