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


class GetItemsTest(unittest.TestCase):
  """Tests for _get_items."""

  @mock.patch('filestore.github_actions.github_api._do_get_request')
  def test_stops_on_empty_page(self, mock_get):
    """Tests that _get_items stops at an empty page even if total_count is
    larger than the number of items returned."""
    pages = [
        {
            'total_count': 3,
            'artifacts': [{
                'name': 'a'
            }, {
                'name': 'b'
            }]
        },
        {
            'total_count': 3,
            'artifacts': []
        },
    ]
    responses = []
    for page in pages:
      response = mock.Mock(status_code=200)
      response.json.return_value = page
      responses.append(response)
    mock_get.side_effect = responses

    # pylint: disable=protected-access
    items = list(github_api._get_items('https://api.example/artifacts', {}))

    self.assertEqual([{'name': 'a'}, {'name': 'b'}], items)
    self.assertEqual(2, mock_get.call_count)
