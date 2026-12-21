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
"""F7: pr_helper.get_pull_request_number raises IndexError when the GitHub API
returns 200 with [] (commit not associated with any PR, e.g. a direct push)."""
import os as _os

ROOT = _os.path.abspath(_os.path.join(_os.path.dirname(__file__), '..', '..'))
import os, sys, traceback
from unittest import mock

sys.path.insert(0, ROOT + '/infra')
import pr_helper

os.environ.update(PRAUTHOR='someone', GITHUBTOKEN='x', PRNUMBER='1')
resp = mock.Mock(ok=True)
resp.json.return_value = []
with mock.patch('requests.get', return_value=resp):
  try:
    print(pr_helper.GithubHandler().get_pull_request_number('a' * 40))
  except Exception:
    traceback.print_exc(limit=-1)
