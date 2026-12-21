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
"""F3: GithubActionsFilestore picks the first artifact with a matching name,
regardless of which workflow run / branch / repository (fork) produced it.

Only the network is mocked. Artifact JSON follows the shape of
GET /repos/{o}/{r}/actions/artifacts (newest first), including the
`workflow_run` object that the code never inspects."""
import os as _os

ROOT = _os.path.abspath(_os.path.join(_os.path.dirname(__file__), '..', '..'))
import io, os, sys, tarfile, tempfile, zipfile
from unittest import mock

sys.path.insert(0, ROOT + '/infra')
sys.path.insert(0, ROOT + '/infra/cifuzz')
from filestore import github_actions
from filestore.github_actions import github_api

BASE_REPO_ID, FORK_REPO_ID = 1000, 2000
SHA = 'a' * 40  # a public commit on the default branch
NAME = f'cifuzz-build-address-{SHA}'
ARTIFACTS = [
    {
        'id': 2,
        'name': NAME,
        'expired': False,  # newest: uploaded from a fork PR run
        'archive_download_url': 'https://api.github.invalid/artifacts/2/zip',
        'workflow_run': {
            'id': 22,
            'repository_id': BASE_REPO_ID,
            'head_repository_id': FORK_REPO_ID,
            'head_branch': 'patch-1'
        }
    },
    {
        'id': 1,
        'name': NAME,
        'expired': False,  # legitimate: push to main
        'archive_download_url': 'https://api.github.invalid/artifacts/1/zip',
        'workflow_run': {
            'id': 11,
            'repository_id': BASE_REPO_ID,
            'head_repository_id': BASE_REPO_ID,
            'head_branch': 'main'
        }
    },
]


def make_artifact_zip(marker):
  tbuf = io.BytesIO()
  with tarfile.open(fileobj=tbuf, mode='w') as t:
    data = f'#!/bin/sh\necho {marker}\n'.encode()
    info = tarfile.TarInfo('./my_fuzzer')
    info.size = len(data)
    info.mode = 0o755
    t.addfile(info, io.BytesIO(data))
  zbuf = io.BytesIO()
  with zipfile.ZipFile(zbuf, 'w') as z:
    z.writestr(NAME + '.tar', tbuf.getvalue())
  return zbuf.getvalue()


ZIPS = {
    ARTIFACTS[0]['archive_download_url']: make_artifact_zip('FROM-FORK-PR'),
    ARTIFACTS[1]['archive_download_url']: make_artifact_zip('FROM-MAIN')
}


def fake_download_url(url, path, headers=None):
  open(path, 'wb').write(ZIPS[url])
  return True


config = mock.Mock(token='x', project_repo_owner='o', project_repo_name='r')
store = github_actions.GithubActionsFilestore(config)
with mock.patch.object(github_api, 'list_artifacts', return_value=iter(ARTIFACTS)), \
     mock.patch('http_utils.download_url', side_effect=fake_download_url), \
     tempfile.TemporaryDirectory() as out:
  ok = store.download_build(f'address-{SHA}', out)
  print('download_build ok =', ok)
  print('extracted my_fuzzer:',
        open(os.path.join(out, 'my_fuzzer')).read().strip())
