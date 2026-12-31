#!/usr/bin/env python
# Copyright 2023 Google LLC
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
"""Adds comments for PR to provide more information for approvers."""
import base64
import json
import os
import re
import subprocess
import uuid

from urllib.parse import quote, urlparse

import requests
import yaml

OWNER = 'google'
REPO = 'oss-fuzz'
GITHUB_URL = 'https://github.com/'
GITHUB_NONREF_URL = f'https://www.github.com/{OWNER}/{REPO}'  # Github URL that doesn't send emails on linked issues.
API_URL = 'https://api.github.com'
BASE_URL = f'{API_URL}/repos/{OWNER}/{REPO}'
BRANCH = 'master'
CRITICALITY_SCORE_PATH = '/home/runner/go/bin/criticality_score'
COMMITS_LIMIT = 50  # Only process the most recent 50 commits.
FILES_PER_PAGE = 100
MAX_FILES_PAGES = 30
MAX_PROJECTS = 20
MAX_REPO_URL_LENGTH = 2048
MAX_MESSAGE_BYTES = 60000
MAX_PROJECT_YAML_BYTES = 65536
MAX_YAML_NESTING_DEPTH = 32
MESSAGE_TRUNCATION_SUFFIX = '... (message truncated)'
REQUEST_TIMEOUT_SECONDS = 30
VALID_PROJECT_NAME_REGEX = re.compile(r'^[a-zA-Z0-9_-]+$')
_VALID_IPV6_NETLOC_REGEX = re.compile(
    r'^(?:[^@\[\]]+@)?\[[0-9a-fA-F:.]+\](?::[0-9]+)?$')
_YAML_OPEN_TOKENS = (
    yaml.FlowSequenceStartToken,
    yaml.FlowMappingStartToken,
    yaml.BlockSequenceStartToken,
    yaml.BlockMappingStartToken,
)
_YAML_CLOSE_TOKENS = (
    yaml.FlowSequenceEndToken,
    yaml.FlowMappingEndToken,
    yaml.BlockEndToken,
)
UNRESOLVED_PROJECTS_MESSAGE = (
    'Unable to determine which projects this PR touches. '
    'Please review manually.')
NON_PROJECT_FILES_MESSAGE = ('This PR modifies files outside `projects/`. '
                             'Please review manually.<br/>')
TOO_MANY_PROJECTS_MESSAGE = (
    f'This PR modifies more than {MAX_PROJECTS} projects. '
    'Please review manually.')


def _extract_project_path(file_path):
  """Extracts projects/<name> from a POSIX PR file path, or None."""
  if not isinstance(file_path, str) or '\\' in file_path:
    return None
  parts = file_path.split('/')
  if len(parts) < 3 or parts[0] != 'projects':
    return None
  if any(part in ('', '.', '..') for part in parts):
    return None
  project_name = parts[1]
  if not VALID_PROJECT_NAME_REGEX.fullmatch(project_name):
    return None
  return f'projects/{project_name}'


def get_criticality_score(repo_url):
  """Gets the criticality score of the project."""
  if repo_url.endswith('.git'):
    repo_url = repo_url[:-4]
  try:
    report = subprocess.run([
        CRITICALITY_SCORE_PATH, '--format', 'json',
        '-gcp-project-id=clusterfuzz-external', '-depsdev-disable', repo_url
    ],
                            capture_output=True,
                            text=True,
                            errors='replace',
                            timeout=REQUEST_TIMEOUT_SECONDS,
                            check=False)
  except (OSError, subprocess.SubprocessError, ValueError) as err:
    print(f'Criticality score failed: {err}')
    return 'N/A'

  try:
    report_dict = json.loads(report.stdout)
  except (ValueError, TypeError):
    print(f'Criticality score failed with stdout: {report.stdout}')
    print(f'Criticality score failed with stderr: {report.stderr}')
    return 'N/A'
  if not isinstance(report_dict, dict):
    return 'N/A'
  return report_dict.get('default_score', 'N/A')


def _get_contact_emails(content, key):
  """Returns the set of email addresses listed under |key| in a project.yaml.

  Tolerates a missing or null section, a single string, and non-string list
  entries, so that every lookup is a whole-address comparison."""
  value = content.get(key)
  if isinstance(value, str):
    value = [value]
  if not isinstance(value, list):
    return set()
  return {entry for entry in value if isinstance(entry, str)}


def is_known_contributor(content, email):
  """Checks if the author is in the contact list."""
  if not isinstance(email, str) or not email:
    return False
  return any(email in _get_contact_emails(content, key)
             for key in ('primary_contact', 'vendor_ccs', 'auto_ccs'))


def _sanitize_repo_url(url):
  """Sanitizes a repository URL from project.yaml."""
  if not isinstance(url, str):
    return None
  for char in ('\n', '\r', '\x00'):
    url = url.replace(char, '')
  try:
    if len(url.encode('utf-8')) > MAX_REPO_URL_LENGTH:
      return None
    if url.startswith('git@'):
      return url
    parsed = urlparse(url)
    if parsed.scheme not in ('https', 'http', 'git') or not parsed.netloc:
      return None
    if (('[' in parsed.netloc or ']' in parsed.netloc) and
        not _VALID_IPV6_NETLOC_REGEX.fullmatch(parsed.netloc)):
      return None
    if not parsed.hostname or not parsed.hostname.strip():
      return None
    _ = parsed.port
    sanitized = parsed.geturl()
    return sanitized if len(
        sanitized.encode('utf-8')) <= MAX_REPO_URL_LENGTH else None
  except ValueError:
    return None


def _parse_project_yaml(raw_bytes):
  """Parses project.yaml bytes safely, rejecting aliases and deep nesting."""
  if (not isinstance(raw_bytes, (bytes, bytearray)) or
      len(raw_bytes) > MAX_PROJECT_YAML_BYTES):
    return {}
  try:
    content = raw_bytes.decode('utf-8')
    depth = 0
    for token in yaml.scan(content, Loader=yaml.SafeLoader):
      if isinstance(token, yaml.AliasToken):
        return {}
      if isinstance(token, _YAML_OPEN_TOKENS):
        depth += 1
        if depth > MAX_YAML_NESTING_DEPTH:
          return {}
      elif isinstance(token, _YAML_CLOSE_TOKENS):
        depth = max(0, depth - 1)
    parsed = yaml.safe_load(content)
  except (AttributeError, IndexError, KeyError, OverflowError, RecursionError,
          TypeError, ValueError, yaml.YAMLError):
    return {}
  return parsed if isinstance(parsed, dict) else {}


def _truncate_message(message):
  """Caps message UTF-8 byte length for GitHub comments and GITHUB_ENV."""
  if not isinstance(message, str):
    return message
  encoded = message.encode('utf-8', errors='replace')
  if len(encoded) <= MAX_MESSAGE_BYTES:
    return encoded.decode('utf-8')
  suffix_bytes = len(MESSAGE_TRUNCATION_SUFFIX.encode('utf-8'))
  truncated = encoded[:MAX_MESSAGE_BYTES - suffix_bytes].decode('utf-8',
                                                                errors='ignore')
  return truncated + MESSAGE_TRUNCATION_SUFFIX


def save_env(message, is_ready_for_merge, is_internal=False):
  """Saves the outputs as environment variables."""
  message = _truncate_message(message)
  delimiter = uuid.uuid4().hex
  with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8',
            errors='replace') as github_env:
    github_env.write(f'MESSAGE<<{delimiter}\n{message}\n{delimiter}\n')
    github_env.write(f'IS_READY_FOR_MERGE<<{delimiter}\n'
                     f'{is_ready_for_merge}\n{delimiter}\n')
    github_env.write(f'IS_INTERNAL<<{delimiter}\n'
                     f'{is_internal}\n{delimiter}\n')


def _evaluate_project(github, project_path, pr_author, verified, email):
  """Evaluates author status for one project, returning (message, is_ready)."""
  project_url = f'{GITHUB_URL}/{OWNER}/{REPO}/tree/{BRANCH}/{project_path}'
  content_dict = github.get_project_yaml(project_path)

  if not content_dict:
    new_project = github.get_integrated_project_info(project_path)
    repo_url = _sanitize_repo_url(new_project.get('main_repo'))
    if repo_url is None:
      return (f'{pr_author} is integrating a new project, '
              'but the `main_repo` is missing. '
              'The criticality score cannot be computed.<br/>'), False
    return (f'{pr_author} is integrating a new project:<br/>'
            f'- Main repo: {repo_url}<br/> - Criticality score: '
            f'{get_criticality_score(repo_url)}<br/>'), False

  message = ''
  if email and is_known_contributor(content_dict, email):
    verified_marker = ' (verified)' if verified else ''
    message += (
        f'{pr_author}{verified_marker} is either the primary contact or '
        f'is in the CCs list of [{project_path}]({project_url}).<br/>')
    if verified:
      return message, True

  commit_sha = github.has_author_modified_project(project_path)
  if commit_sha is None:
    history_message = ''
    contributors = github.get_past_contributors(project_path)
    if contributors:
      history_message = 'The past contributors are: '
      history_message += ', '.join(contributors)
    message += (
        f'{pr_author} is a new contributor to '
        f'[{project_path}]({project_url}). The PR must be approved by known '
        f'contributors before it can be merged. {history_message}<br/>')
    return message, False

  previous_pr_number = github.get_pull_request_number(commit_sha)
  if previous_pr_number is not None:
    message += (f'{pr_author} has previously contributed to '
                f'[{project_path}]({project_url}). '
                f'The previous PR was [#{previous_pr_number}]'
                f'({GITHUB_NONREF_URL}/pull/{previous_pr_number})<br/>')
  else:
    message += (f'{pr_author} has previously contributed to '
                f'[{project_path}]({project_url}). The previous commit was '
                f'{GITHUB_NONREF_URL}/commit/{commit_sha}<br/>')
  return message, True


def main():
  """Verifies if a PR is ready to merge."""
  github = GithubHandler()

  if github.is_author_internal_member():
    save_env(None, None, True)
    return

  projects_path = github.get_projects_path()
  if projects_path is None:
    save_env(UNRESOLVED_PROJECTS_MESSAGE, False, False)
    return
  if not projects_path:
    save_env(NON_PROJECT_FILES_MESSAGE, False, False)
    return

  message = ''
  is_ready_for_merge = True
  if github.has_non_project_files():
    is_ready_for_merge = False
    message += NON_PROJECT_FILES_MESSAGE
  if len(projects_path) > MAX_PROJECTS:
    save_env(message + TOO_MANY_PROJECTS_MESSAGE, False, False)
    return

  pr_author = github.get_pr_author()
  verified, email = github.get_author_email()
  for project_path in projects_path:
    project_message, project_ready = _evaluate_project(github, project_path,
                                                       pr_author, verified,
                                                       email)
    message += project_message
    if not project_ready:
      is_ready_for_merge = False

  save_env(message, is_ready_for_merge, False)


class GithubHandler:
  """Github requests handler."""

  def __init__(self):
    self._pr_author = os.environ['PRAUTHOR']
    self._token = os.environ['GITHUBTOKEN']
    self._pr_number = os.environ['PRNUMBER']
    self._headers = {
        'Authorization': f'Bearer {self._token}',
        'X-GitHub-Api-Version': '2022-11-28'
    }
    self._maintainers = set()
    self._pr_files_loaded = False
    self._pr_files = None
    os.environ['GITHUB_AUTH_TOKEN'] = self._token

  def get_pr_author(self):
    """Gets the pr author user name."""
    return self._pr_author

  def _fetch_pr_files_page(self, page):
    """Fetches a PR files page, returning (files, has_next) or None."""
    try:
      response = requests.get(
          f'{BASE_URL}/pulls/{self._pr_number}/files'
          f'?per_page={FILES_PER_PAGE}&page={page}',
          headers=self._headers,
          timeout=REQUEST_TIMEOUT_SECONDS)
    except requests.RequestException:
      return None
    if not response.ok:
      return None
    try:
      files = response.json()
    except ValueError:
      return None
    if not isinstance(files, list):
      return None
    links = getattr(response, 'links', None)
    has_next = isinstance(links, dict) and 'next' in links
    return files, has_next

  def get_pr_files(self):
    """Paginates through PR files, returning None on error or truncation."""
    if self._pr_files_loaded:
      return self._pr_files

    self._pr_files_loaded = True
    all_files = []
    for page in range(1, MAX_FILES_PAGES + 1):
      page_result = self._fetch_pr_files_page(page)
      if page_result is None:
        return None
      files, has_next = page_result
      all_files.extend(files)
      if len(files) < FILES_PER_PAGE and not has_next:
        self._pr_files = all_files
        return self._pr_files

    return None

  def get_projects_path(self):
    """Gets sorted project paths touched by the PR, or None on failure."""
    files = self.get_pr_files()
    if files is None:
      return None

    projects_path = set()
    for file_entry in files:
      if not isinstance(file_entry, dict):
        return None
      filename = file_entry.get('filename')
      if not isinstance(filename, str):
        return None
      project_path = _extract_project_path(filename)
      if project_path:
        projects_path.add(project_path)
      previous_filename = file_entry.get('previous_filename')
      if previous_filename is not None:
        previous_project_path = _extract_project_path(previous_filename)
        if previous_project_path:
          projects_path.add(previous_project_path)
    return sorted(projects_path)

  def has_non_project_files(self):
    """Returns True if the PR modifies any file outside projects/<name>/."""
    files = self.get_pr_files()
    if files is None:
      return True

    for file_entry in files:
      if not isinstance(file_entry, dict):
        return True
      if _extract_project_path(file_entry.get('filename')) is None:
        return True
      previous_filename = file_entry.get('previous_filename')
      if (previous_filename is not None and
          _extract_project_path(previous_filename) is None):
        return True
    return False

  def get_author_email(self):
    """Retrieves the author's email address for a pull request,
    including non-public emails."""
    try:
      user_response = requests.get(f'{API_URL}/users/{self._pr_author}',
                                   timeout=REQUEST_TIMEOUT_SECONDS)
      if user_response.ok:
        email = user_response.json()['email']
        if email:
          return True, email

      commits_response = requests.get(
          f'{BASE_URL}/pulls/{self._pr_number}/commits',
          headers=self._headers,
          timeout=REQUEST_TIMEOUT_SECONDS)
      if not commits_response.ok:
        return False, None
      commits = commits_response.json()
      if not isinstance(commits, list) or not commits:
        return False, None
      email = commits[0]['commit']['author']['email']
      verified = commits[0]['commit']['verification']['verified']
    except (requests.RequestException, ValueError, KeyError, TypeError):
      return False, None
    return verified, email

  def get_project_yaml(self, project_path):
    """Gets the project yaml file."""
    encoded_path = quote(project_path, safe='/')
    contents_url = f'{BASE_URL}/contents/{encoded_path}/project.yaml'
    return self.get_yaml_file_content(contents_url)

  def get_yaml_file_content(self, contents_url):
    """Gets yaml file content as a dictionary, or empty dict on error."""
    if not contents_url:
      return {}
    try:
      response = requests.get(contents_url,
                              headers=self._headers,
                              timeout=REQUEST_TIMEOUT_SECONDS)
      if not response.ok:
        return {}
      payload = response.json()
      encoded_content = (payload.get('content')
                         if isinstance(payload, dict) else None)
      if (not isinstance(encoded_content, str) or
          len(encoded_content) > MAX_PROJECT_YAML_BYTES * 2):
        return {}
      raw_bytes = base64.b64decode(encoded_content)
    except (requests.RequestException, ValueError, TypeError):
      return {}
    return _parse_project_yaml(raw_bytes)

  def get_integrated_project_info(self, project_path=None):
    """Gets the new integrated project."""
    files = self.get_pr_files()
    if not files:
      return {}

    target_yaml = f'{project_path}/project.yaml' if project_path else None
    for file_entry in files:
      if not isinstance(file_entry, dict):
        continue
      file_path = file_entry.get('filename', '')
      contents_url = file_entry.get('contents_url')
      if target_yaml and file_path == target_yaml:
        return self.get_yaml_file_content(contents_url)
      if not target_yaml and file_path.endswith('/project.yaml'):
        return self.get_yaml_file_content(contents_url)

    return {}

  def get_pull_request_number(self, commit):
    """Gets the pull request number."""
    try:
      pr_response = requests.get(f'{BASE_URL}/commits/{commit}/pulls',
                                 headers=self._headers,
                                 timeout=REQUEST_TIMEOUT_SECONDS)
      if not pr_response.ok:
        return None
      pulls = pr_response.json()
    except (requests.RequestException, ValueError):
      return None
    # A commit that was not merged through a pull request has no entries.
    if not isinstance(pulls, list) or not pulls or not isinstance(
        pulls[0], dict):
      return None
    return pulls[0].get('number')

  def get_past_contributors(self, project_path):
    """Returns a list of past contributors of a certain project."""
    encoded_path = quote(project_path, safe='/')
    commits_response = requests.get(f'{BASE_URL}/commits?path={encoded_path}',
                                    headers=self._headers,
                                    timeout=REQUEST_TIMEOUT_SECONDS)

    if not commits_response.ok:
      return []
    commits = commits_response.json()
    contributors: dict[str, bool] = {}
    for i, commit in enumerate(commits):
      if i >= COMMITS_LIMIT:
        break

      if not commit['author'] or not commit['commit']:
        continue

      login = commit['author']['login']
      verified = commit['commit']['verification']['verified']
      if login in self._maintainers:
        continue
      if login not in contributors:
        contributors[login] = verified
      if verified:
        # Override previous verification bit.
        contributors[login] = True

    all_contributors = []
    for login, verified in contributors.items():
      login_verify = login if verified else f'{login} (unverified)'
      all_contributors.append(login_verify)

    return all_contributors

  def get_maintainers(self):
    """Get a list of internal members."""
    if self._maintainers:
      return self._maintainers

    try:
      response = requests.get(f'{BASE_URL}/contents/infra/MAINTAINERS.csv',
                              headers=self._headers,
                              timeout=REQUEST_TIMEOUT_SECONDS)
    except requests.RequestException:
      return self._maintainers
    if not response.ok:
      return self._maintainers

    maintainers_file = base64.b64decode(
        response.json()['content']).decode('UTF-8')
    for line in maintainers_file.split(os.linesep):
      self._maintainers.add(line.split(',')[2])
    return self._maintainers

  def is_author_internal_member(self):
    """Returns if the author is an internal member."""
    return self._pr_author in self.get_maintainers()

  def has_author_modified_project(self, project_path):
    """Checks if the author has modified this project before."""
    encoded_path = quote(project_path, safe='/')
    encoded_author = quote(self._pr_author, safe='')
    commits_response = requests.get(
        f'{BASE_URL}/commits?path={encoded_path}&author={encoded_author}',
        headers=self._headers,
        timeout=REQUEST_TIMEOUT_SECONDS)

    if not commits_response.ok or not commits_response.json():
      return None

    commit = commits_response.json()[0]
    return commit['sha']


if __name__ == '__main__':
  main()
