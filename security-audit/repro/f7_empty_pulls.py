"""F7: pr_helper.get_pull_request_number raises IndexError when the GitHub API
returns 200 with [] (commit not associated with any PR, e.g. a direct push)."""
import os as _os
ROOT = _os.path.abspath(_os.path.join(_os.path.dirname(__file__), '..', '..'))
import os, sys, traceback
from unittest import mock
sys.path.insert(0, ROOT + '/infra')
import pr_helper
os.environ.update(PRAUTHOR='someone', GITHUBTOKEN='x', PRNUMBER='1')
resp = mock.Mock(ok=True); resp.json.return_value = []
with mock.patch('requests.get', return_value=resp):
  try:
    print(pr_helper.GithubHandler().get_pull_request_number('a' * 40))
  except Exception:
    traceback.print_exc(limit=-1)
