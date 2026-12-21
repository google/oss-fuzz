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
"""F1: pr_helper crashes on project.yaml with `vendor_ccs:` (null)."""
import os as _os

ROOT = _os.path.abspath(_os.path.join(_os.path.dirname(__file__), '..', '..'))
import sys, traceback

sys.path.insert(0, ROOT + '/infra')
import pr_helper

raw = open(ROOT + '/projects/jsoup/project.yaml', 'rb').read()
content = pr_helper._parse_project_yaml(
    raw)  # same path as get_yaml_file_content
print('parsed vendor_ccs =', repr(content.get('vendor_ccs')))


class FakeGithub:

  def get_project_yaml(self, _):
    return content

  def has_author_modified_project(self, _):
    return None

  def get_past_contributors(self, _):
    return []


try:
  # An external contributor whose (verified) email is not the primary contact.
  print(
      pr_helper._evaluate_project(FakeGithub(), 'projects/jsoup', 'someone',
                                  True, 'someone@example.com'))
except Exception:
  traceback.print_exc()
  sys.exit(1)
