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
"""PR helper env variable injection and URL sanitization tests."""

import base64
import os
import subprocess
import tempfile
import unittest
from unittest import mock

import pr_helper

# pylint: disable=protected-access


def _parse_github_env(content):
  """Parses GITHUB_ENV content into a dict of env var names to values."""
  env_vars = {}
  lines = content.split('\n')
  i = 0
  while i < len(lines):
    line = lines[i]
    if '<<' in line:
      name, delim = line.split('<<', 1)
      vals = []
      i += 1
      while i < len(lines) and lines[i] != delim:
        vals.append(lines[i])
        i += 1
      env_vars[name] = '\n'.join(vals)
    elif '=' in line:
      name, val = line.split('=', 1)
      env_vars[name] = val
    i += 1
  return env_vars


class ParseGithubEnvTest(unittest.TestCase):
  """Verify the test helper parses both GITHUB_ENV formats correctly."""

  def test_key_value_format(self):
    """KEY=value lines are parsed correctly."""
    content = 'FOO=bar\nBAZ=qux\n'
    self.assertEqual(_parse_github_env(content), {'FOO': 'bar', 'BAZ': 'qux'})

  def test_delimiter_format(self):
    """KEY<<DELIM blocks are parsed correctly, including multiline values."""
    content = 'MSG<<EOF\nhello\nworld\nEOF\nOTHER<<END\nval\nEND\n'
    env_vars = _parse_github_env(content)
    self.assertEqual(env_vars['MSG'], 'hello\nworld')
    self.assertEqual(env_vars['OTHER'], 'val')


class SaveEnvTest(unittest.TestCase):
  """Verify save_env blocks env variable injection via GITHUB_ENV."""

  def setUp(self):
    self.env_file = tempfile.NamedTemporaryFile(mode='w',
                                                delete=False,
                                                suffix='.env')
    self.env_file.close()
    self.patcher = mock.patch.dict(os.environ,
                                   {'GITHUB_ENV': self.env_file.name})
    self.patcher.start()

  def tearDown(self):
    self.patcher.stop()
    os.unlink(self.env_file.name)

  def _read_env_file(self):
    with open(self.env_file.name, 'r', encoding='utf-8') as env_file:
      return env_file.read()

  @mock.patch('pr_helper.uuid.uuid4')
  def test_save_env_basic(self, mock_uuid):
    """Normal values produce correct delimiter-based output."""
    mock_uuid.return_value.hex = 'deadbeef'
    pr_helper.save_env('hello world', True, False)
    expected = ('MESSAGE<<deadbeef\nhello world\ndeadbeef\n'
                'IS_READY_FOR_MERGE<<deadbeef\nTrue\ndeadbeef\n'
                'IS_INTERNAL<<deadbeef\nFalse\ndeadbeef\n')
    self.assertEqual(self._read_env_file(), expected)

  def test_save_env_newline_injection_blocked(self):
    """Newlines in message must not inject extra env vars."""
    malicious = 'hello\nGITHUB_API_URL=https://evil.com'
    pr_helper.save_env(malicious, True, False)
    env_vars = _parse_github_env(self._read_env_file())
    self.assertNotIn('GITHUB_API_URL', env_vars)
    self.assertEqual(len(env_vars), 3)

  def test_save_env_carriage_return_injection_blocked(self):
    """Carriage returns (\\r\\n, \\r) must not enable injection."""
    pr_helper.save_env('a\r\nEVIL=1\rb', True, False)
    env_vars = _parse_github_env(self._read_env_file())
    self.assertNotIn('EVIL', env_vars)
    self.assertEqual(len(env_vars), 3)

  def test_save_env_injection_via_all_fields(self):
    """Injection via is_ready_for_merge and is_internal is blocked."""
    pr_helper.save_env('msg', 'True\nEVIL=1', 'False\nEVIL=2')
    env_vars = _parse_github_env(self._read_env_file())
    self.assertNotIn('EVIL', env_vars)
    self.assertEqual(len(env_vars), 3)

  @mock.patch('pr_helper.uuid.uuid4')
  def test_save_env_none_values(self, mock_uuid):
    """None values (internal member path) are written safely."""
    mock_uuid.return_value.hex = 'deadbeef'
    pr_helper.save_env(None, None, True)
    expected = ('MESSAGE<<deadbeef\nNone\ndeadbeef\n'
                'IS_READY_FOR_MERGE<<deadbeef\nNone\ndeadbeef\n'
                'IS_INTERNAL<<deadbeef\nTrue\ndeadbeef\n')
    self.assertEqual(self._read_env_file(), expected)

  def test_save_env_full_attack_scenario(self):
    """Reproduces the reported attack: malicious main_repo
    exfiltrating GITHUB_TOKEN."""
    attack_url = ('https://github.com/attacker/repo\n'
                  'GITHUB_API_URL=https://evil.com\nx=1')
    message = (f'user is integrating a new project:<br/>'
               f'- Main repo: {attack_url}<br/>'
               f' - Criticality score: N/A<br/>')
    pr_helper.save_env(message, False, False)
    env_vars = _parse_github_env(self._read_env_file())
    self.assertNotIn('GITHUB_API_URL', env_vars)
    self.assertNotIn('x', env_vars)
    self.assertEqual(len(env_vars), 3)

  def test_save_env_truncates_oversized_ascii_and_utf8_messages(self):
    """Oversized ASCII and multi-byte UTF-8 messages stay within byte cap."""
    oversized_ascii = 'a' * (pr_helper.MAX_MESSAGE_BYTES + 10000)
    pr_helper.save_env(oversized_ascii, False, False)
    env_vars = _parse_github_env(self._read_env_file())
    self.assertLessEqual(len(env_vars['MESSAGE'].encode('utf-8')),
                         pr_helper.MAX_MESSAGE_BYTES)
    self.assertTrue(env_vars['MESSAGE'].endswith(
        pr_helper.MESSAGE_TRUNCATION_SUFFIX))

    with open(self.env_file.name, 'w', encoding='utf-8'):
      pass
    oversized_utf8 = '\u00e9' * (pr_helper.MAX_MESSAGE_BYTES // 2 + 500)
    pr_helper.save_env(oversized_utf8, False, False)
    env_vars = _parse_github_env(self._read_env_file())
    self.assertLessEqual(len(env_vars['MESSAGE'].encode('utf-8')),
                         pr_helper.MAX_MESSAGE_BYTES)
    self.assertTrue(env_vars['MESSAGE'].endswith(
        pr_helper.MESSAGE_TRUNCATION_SUFFIX))

  def test_save_env_sanitizes_lone_surrogates(self):
    """Short and oversized messages with lone surrogates write valid UTF-8."""
    pr_helper.save_env('prefix\ud800suffix\udc80', False, False)
    env_vars = _parse_github_env(self._read_env_file())
    self.assertEqual(env_vars['MESSAGE'], 'prefix?suffix?')

    with open(self.env_file.name, 'w', encoding='utf-8'):
      pass
    pr_helper.save_env('\ud800' * (pr_helper.MAX_MESSAGE_BYTES + 100), False,
                       False)
    env_vars = _parse_github_env(self._read_env_file())
    self.assertLessEqual(len(env_vars['MESSAGE'].encode('utf-8')),
                         pr_helper.MAX_MESSAGE_BYTES)
    self.assertTrue(env_vars['MESSAGE'].endswith(
        pr_helper.MESSAGE_TRUNCATION_SUFFIX))


class SanitizeRepoUrlTest(unittest.TestCase):
  """Verify _sanitize_repo_url strips control chars and validates scheme."""

  def test_valid_url_unchanged(self):
    """Valid https, http, git://, and git@ URLs pass through unchanged."""
    urls = [
        'https://github.com/google/oss-fuzz',
        'https://github.com/abseil/abseil-cpp.git',
        'https://bitbucket.org/nielsenb/aniso8601',
        'https://chromium.googlesource.com/angle/angle',
        'https://gitbox.apache.org/repos/asf/commons-io.git',
        'https://github.com/apache/tika/',
        'http://github.com/matthewwithanm/python-markdownify',
        'git://git.gnupg.org/gnupg.git',
        'git://code.qt.io/qt/qt5.git',
        'git@github.com:typetools/checker-framework.git',
        'git@github.com:google/jimfs.git',
    ]
    for url in urls:
      self.assertEqual(pr_helper._sanitize_repo_url(url), url)

  def test_url_with_newline_injection(self):
    """Newline-based env var injection payload is neutralized."""
    url = 'https://github.com/attacker/repo\nGITHUB_API_URL=https://evil.com'
    result = pr_helper._sanitize_repo_url(url)
    self.assertIsNotNone(result)
    self.assertNotIn('\n', result)

  def test_url_with_carriage_return(self):
    """Carriage returns are stripped from URLs."""
    result = pr_helper._sanitize_repo_url(
        'https://github.com/example/repo\r\nEVIL=1')
    self.assertIsNotNone(result)
    self.assertNotIn('\r', result)
    self.assertNotIn('\n', result)

  def test_url_with_null_byte(self):
    """Null bytes are stripped from URLs."""
    result = pr_helper._sanitize_repo_url('https://github.com/example/repo\x00')
    self.assertIsNotNone(result)
    self.assertNotIn('\x00', result)

  def test_none_returns_none(self):
    """None input returns None (preserves missing main_repo check)."""
    self.assertIsNone(pr_helper._sanitize_repo_url(None))

  def test_url_with_git_suffix(self):
    """URLs with .git suffix are preserved."""
    url = 'https://github.com/google/oss-fuzz.git'
    self.assertEqual(pr_helper._sanitize_repo_url(url), url)

  def test_invalid_scheme_rejected(self):
    """ftp://, file://, and bare strings are rejected."""
    self.assertIsNone(pr_helper._sanitize_repo_url('ftp://example.com/repo'))
    self.assertIsNone(pr_helper._sanitize_repo_url('file:///etc/passwd'))
    self.assertIsNone(pr_helper._sanitize_repo_url('not-a-url'))

  def test_ssh_url_with_newline_injection(self):
    """SSH-style git@ URLs have control chars stripped."""
    url = 'git@github.com:google/repo.git\nEVIL=1'
    result = pr_helper._sanitize_repo_url(url)
    self.assertNotIn('\n', result)
    self.assertEqual(result, 'git@github.com:google/repo.gitEVIL=1')

  def test_oversized_url_rejected(self):
    """URLs exceeding MAX_REPO_URL_LENGTH bytes are rejected."""
    prefix = 'https://github.com/org/'
    at_limit = prefix + 'a' * (pr_helper.MAX_REPO_URL_LENGTH - len(prefix))
    over_limit = at_limit + 'a'
    self.assertEqual(pr_helper._sanitize_repo_url(at_limit), at_limit)
    self.assertIsNone(pr_helper._sanitize_repo_url(over_limit))
    self.assertIsNone(
        pr_helper._sanitize_repo_url('git@github.com:' +
                                     'a' * pr_helper.MAX_REPO_URL_LENGTH))

  def test_lone_surrogates_and_invalid_ipv6_rejected(self):
    """URLs with lone surrogates, invalid IPv6, or non-str types return None."""
    self.assertIsNone(
        pr_helper._sanitize_repo_url('https://github.com/a/b\ud800'))
    self.assertIsNone(pr_helper._sanitize_repo_url('git@github.com:a/b\udc80'))
    self.assertIsNone(pr_helper._sanitize_repo_url('https://[invalid'))
    self.assertIsNone(pr_helper._sanitize_repo_url('https://[::1]foo/bar'))
    self.assertIsNone(
        pr_helper._sanitize_repo_url('https://user[foo]@[::1]/repo'))
    self.assertIsNone(
        pr_helper._sanitize_repo_url('https://user]foo@[::1]/repo'))
    self.assertIsNone(pr_helper._sanitize_repo_url('https://user@/repo'))
    self.assertIsNone(pr_helper._sanitize_repo_url('https://:80/repo'))
    self.assertIsNone(pr_helper._sanitize_repo_url('https://   /repo'))
    self.assertIsNone(
        pr_helper._sanitize_repo_url('https://example.com:99999/repo'))
    self.assertIsNone(pr_helper._sanitize_repo_url(['https://github.com/a/b']))
    self.assertIsNone(pr_helper._sanitize_repo_url({'url': 'https://a.com'}))
    self.assertIsNone(pr_helper._sanitize_repo_url(12345))


class GetCriticalityScoreTest(unittest.TestCase):
  """Verify criticality_score subprocess failures fail gracefully."""

  @mock.patch('pr_helper.subprocess.run')
  def test_returns_na_on_timeout_oserror_or_non_dict_json(self, mock_run):
    """Timeouts, OSError, ValueError, and non-dict JSON return N/A safely."""
    mock_run.side_effect = subprocess.TimeoutExpired(cmd='criticality_score',
                                                     timeout=30)
    self.assertEqual(pr_helper.get_criticality_score('https://github.com/a/b'),
                     'N/A')

    mock_run.side_effect = OSError('Argument list too long')
    self.assertEqual(pr_helper.get_criticality_score('https://github.com/a/b'),
                     'N/A')

    mock_run.side_effect = UnicodeEncodeError('utf-8', '\ud800', 0, 1,
                                              'surrogates not allowed')
    self.assertEqual(pr_helper.get_criticality_score('https://github.com/a/b'),
                     'N/A')

    mock_run.side_effect = None
    mock_run.return_value = mock.Mock(stdout='null', stderr='')
    self.assertEqual(pr_helper.get_criticality_score('https://github.com/a/b'),
                     'N/A')


class IsKnownContributorTest(unittest.TestCase):
  """Verify contact-list matching in is_known_contributor."""

  def test_primary_contact_match(self):
    """Email matching primary_contact is recognized."""
    content = {
        'primary_contact': 'user@example.com',
        'vendor_ccs': [],
        'auto_ccs': []
    }
    self.assertTrue(pr_helper.is_known_contributor(content, 'user@example.com'))

  def test_vendor_ccs_match(self):
    """Email in vendor_ccs list is recognized."""
    content = {
        'primary_contact': 'other@example.com',
        'vendor_ccs': ['user@example.com'],
        'auto_ccs': []
    }
    self.assertTrue(pr_helper.is_known_contributor(content, 'user@example.com'))

  def test_auto_ccs_match(self):
    """Email in auto_ccs list is recognized."""
    content = {
        'primary_contact': 'other@example.com',
        'vendor_ccs': [],
        'auto_ccs': ['user@example.com']
    }
    self.assertTrue(pr_helper.is_known_contributor(content, 'user@example.com'))

  def test_no_match(self):
    """Unknown email is not recognized as a contributor."""
    content = {
        'primary_contact': 'other@example.com',
        'vendor_ccs': [],
        'auto_ccs': []
    }
    self.assertFalse(pr_helper.is_known_contributor(content,
                                                    'user@example.com'))

  def test_null_cc_sections(self):
    """A bare `vendor_ccs:` or `auto_ccs:` (null) does not raise."""
    content = pr_helper._parse_project_yaml(
        b'primary_contact: "other@example.com"\nvendor_ccs:\nauto_ccs:\n')
    self.assertIsNone(content['vendor_ccs'])
    self.assertFalse(pr_helper.is_known_contributor(content,
                                                    'user@example.com'))

  def test_string_cc_section_needs_whole_address(self):
    """A string-valued CC section is not substring-matched."""
    content = {
        'primary_contact': 'other@example.com',
        'vendor_ccs': 'alice@example.com, bob@example.com',
        'auto_ccs': 'carol@example.com',
    }
    for email in ('e@example.com', '@', 'a', 'bob@example.com'):
      self.assertFalse(pr_helper.is_known_contributor(content, email), email)
    self.assertTrue(pr_helper.is_known_contributor(content,
                                                   'carol@example.com'))

  def test_non_string_entries_ignored(self):
    """Non-string list entries neither match nor raise."""
    content = {
        'primary_contact': None,
        'vendor_ccs': [None, 5, {
            'a': 'b'
        }],
        'auto_ccs': ['user@example.com']
    }
    self.assertTrue(pr_helper.is_known_contributor(content, 'user@example.com'))
    self.assertFalse(pr_helper.is_known_contributor(content, '5'))

  def test_empty_email(self):
    """An empty or missing email never matches."""
    content = {'primary_contact': '', 'auto_ccs': ['']}
    self.assertFalse(pr_helper.is_known_contributor(content, ''))
    self.assertFalse(pr_helper.is_known_contributor(content, None))


class _FakeResponse:
  """Minimal HTTP response stub for GithubHandler tests."""

  def __init__(self, status_code, payload=None, json_error=False, links=None):
    self.status_code = status_code
    self.ok = 200 <= status_code < 300
    self._payload = payload
    self._json_error = json_error
    self.links = links or {}

  def json(self):
    """Returns the configured payload or raises ValueError."""
    if self._json_error:
      raise ValueError('invalid json')
    return self._payload


class GetProjectsPathTest(unittest.TestCase):
  """Verify pagination, fail-closed errors, renames, and non-project checks."""

  def setUp(self):
    self.env_patcher = mock.patch.dict(os.environ, {
        'PRAUTHOR': 'contributor',
        'GITHUBTOKEN': 'test-token',
        'PRNUMBER': '42',
    })
    self.env_patcher.start()
    self.handler = pr_helper.GithubHandler()

  def tearDown(self):
    self.env_patcher.stop()

  @mock.patch('pr_helper.requests.get')
  def test_paginates_across_multiple_pages(self, mock_get):
    """Files past page 1 are discovered and sorted deterministically."""
    page1 = [{'filename': f'projects/alpha/file-{i}.txt'} for i in range(100)]
    page2 = [{'filename': 'projects/zeta/Dockerfile'}]
    mock_get.side_effect = [
        _FakeResponse(200, page1),
        _FakeResponse(200, page2),
    ]

    projects = self.handler.get_projects_path()
    self.assertEqual(projects, ['projects/alpha', 'projects/zeta'])
    self.assertFalse(self.handler.has_non_project_files())
    self.assertEqual(mock_get.call_count, 2)
    self.assertIn('per_page=100&page=1', mock_get.call_args_list[0].args[0])
    self.assertIn('per_page=100&page=2', mock_get.call_args_list[1].args[0])

  @mock.patch('pr_helper.requests.get')
  def test_fails_closed_when_truncated_at_max_pages(self, mock_get):
    """PRs hitting the 3000-file pagination ceiling return None."""
    full_page = [{'filename': 'projects/alpha/a.txt'}] * 100
    mock_get.return_value = _FakeResponse(200, full_page)

    self.assertIsNone(self.handler.get_projects_path())
    self.assertTrue(self.handler.has_non_project_files())
    self.assertEqual(mock_get.call_count, pr_helper.MAX_FILES_PAGES)

  @mock.patch('pr_helper.requests.get')
  def test_fails_closed_on_api_error_or_exception(self, mock_get):
    """Non-2xx responses, network errors, and malformed payloads return None."""
    mock_get.return_value = _FakeResponse(500, {'message': 'Server Error'})
    self.assertIsNone(self.handler.get_projects_path())

    self.handler = pr_helper.GithubHandler()
    mock_get.side_effect = pr_helper.requests.RequestException('timeout')
    self.assertIsNone(self.handler.get_projects_path())

    self.handler = pr_helper.GithubHandler()
    mock_get.side_effect = None
    mock_get.return_value = _FakeResponse(200, json_error=True)
    self.assertIsNone(self.handler.get_projects_path())

    self.handler = pr_helper.GithubHandler()
    mock_get.return_value = _FakeResponse(200, {'not': 'a list'})
    self.assertIsNone(self.handler.get_projects_path())

  @mock.patch('pr_helper.requests.get')
  def test_detects_renamed_project_and_non_project_files(self, mock_get):
    """Renames out of a project and non-project files are detected."""
    mock_get.return_value = _FakeResponse(200, [{
        'filename': 'projects/attacker/Dockerfile',
        'previous_filename': 'projects/victim/Dockerfile',
    }, {
        'filename': '.github/workflows/pr_helper.yml',
    }])

    self.assertEqual(self.handler.get_projects_path(),
                     ['projects/attacker', 'projects/victim'])
    self.assertTrue(self.handler.has_non_project_files())

  @mock.patch('pr_helper.requests.get')
  def test_rejects_traversal_and_top_level_projects_file(self, mock_get):
    """Top-level files under projects/ and .. segments are non-project files."""
    mock_get.return_value = _FakeResponse(200, [{
        'filename': 'projects/README.md',
    }, {
        'filename': 'projects/../infra/helper.py',
    }, {
        'filename': 'projects/curl/sub/../Dockerfile',
    }, {
        'filename': 'projects/curl#x/Dockerfile',
    }, {
        'filename': 'projects/curl%2fproject.yaml?x=/Dockerfile',
    }, {
        'filename': 'projects\\curl\\Dockerfile',
    }])

    self.assertEqual(self.handler.get_projects_path(), [])
    self.assertTrue(self.handler.has_non_project_files())

  @mock.patch('pr_helper.requests.get')
  def test_exact_100_files_and_link_next_pagination(self, mock_get):
    """Exact 100-file PR succeeds and Link rel=next forces extra page fetch."""
    page1 = [{'filename': f'projects/alpha/f-{i}.txt'} for i in range(100)]
    mock_get.side_effect = [
        _FakeResponse(200, page1),
        _FakeResponse(200, []),
    ]
    self.assertEqual(self.handler.get_projects_path(), ['projects/alpha'])
    self.assertFalse(self.handler.has_non_project_files())
    self.assertEqual(mock_get.call_count, 2)

    self.handler = pr_helper.GithubHandler()
    mock_get.reset_mock()
    mock_get.side_effect = [
        _FakeResponse(200, [{
            'filename': 'projects/alpha/a.txt'
        }],
                      links={'next': {
                          'url': 'https://api.github.com/next'
                      }}),
        _FakeResponse(200, [{
            'filename': 'projects/beta/b.txt'
        }]),
    ]
    self.assertEqual(self.handler.get_projects_path(),
                     ['projects/alpha', 'projects/beta'])
    self.assertEqual(mock_get.call_count, 2)

  @mock.patch('pr_helper.requests.get')
  def test_removed_file_and_null_previous_filename(self, mock_get):
    """Removed project files with previous_filename=None are handled safely."""
    mock_get.return_value = _FakeResponse(200, [{
        'filename': 'projects/alpha/obsolete.txt',
        'status': 'removed',
        'previous_filename': None,
    }])
    self.assertEqual(self.handler.get_projects_path(), ['projects/alpha'])
    self.assertFalse(self.handler.has_non_project_files())

  @mock.patch('pr_helper.requests.get')
  def test_get_integrated_project_info_and_malformed_yaml(self, mock_get):
    """Matches target project and returns empty dict on malformed YAML."""
    valid_b64 = base64.b64encode(
        b'main_repo: https://github.com/example/newproj\n').decode('ascii')
    mock_get.side_effect = [
        _FakeResponse(200, [{
            'filename': 'projects/existing/build.sh',
            'contents_url': 'https://api.github.com/existing',
        }, {
            'filename': 'projects/newproj/project.yaml',
            'contents_url': 'https://api.github.com/newproj/yaml',
        }]),
        _FakeResponse(200, {'content': valid_b64}),
    ]
    info = self.handler.get_integrated_project_info('projects/newproj')
    self.assertEqual(info, {'main_repo': 'https://github.com/example/newproj'})

    self.handler = pr_helper.GithubHandler()
    empty_b64 = base64.b64encode(b'').decode('ascii')
    mock_get.side_effect = [
        _FakeResponse(200, [{
            'filename': 'projects/empty/project.yaml',
            'contents_url': 'https://api.github.com/empty/yaml',
        }]),
        _FakeResponse(200, {'content': empty_b64}),
    ]
    self.assertEqual(self.handler.get_integrated_project_info('projects/empty'),
                     {})

  @mock.patch('pr_helper.requests.get')
  def test_get_yaml_file_content_blocks_yaml_dos_payloads(self, mock_get):
    """YAML alias bombs, deep nesting, overflow, and huge blobs return {}."""
    merge_bomb_lines = ['a0: &a0 {x: 1}']
    for i in range(1, 30):
      merge_bomb_lines.append(f'a{i}: &a{i}\n  <<: [*a{i - 1}, *a{i - 1}]')
    payloads = [
        '\n'.join(merge_bomb_lines).encode('utf-8'),
        ('[' * 1500 + ']' * 1500).encode('utf-8'),
        ('a: 1:' + ':'.join(['59'] * 1000) + '.5').encode('utf-8'),
        b'a: ' + b'x' * (pr_helper.MAX_PROJECT_YAML_BYTES + 1),
        b'a: !!bool bogus',
        b'a: !!int ""',
        b'a: !!int "-"',
        b'a: !!float ""',
        b'a: !!timestamp bogus',
        b'a: !!binary "not-base64!!!"',
        b'a: !!pairs [1]',
    ]
    for raw_payload in payloads:
      encoded = base64.b64encode(raw_payload).decode('ascii')
      mock_get.return_value = _FakeResponse(200, {'content': encoded})
      self.assertEqual(
          self.handler.get_yaml_file_content('https://api.github.com/yaml'), {})

  def test_parse_project_yaml_rejects_non_bytes_input(self):
    """Non-bytes input to _parse_project_yaml returns {}."""
    self.assertEqual(pr_helper._parse_project_yaml(None), {})
    self.assertEqual(pr_helper._parse_project_yaml('main_repo: x'), {})


class MainFailClosedTest(unittest.TestCase):
  """Verify main() never fails open on empty, error, or mixed PRs."""

  def setUp(self):
    self.env_file = tempfile.NamedTemporaryFile(mode='w',
                                                delete=False,
                                                suffix='.env')
    self.env_file.close()
    self.env_patcher = mock.patch.dict(
        os.environ, {
            'PRAUTHOR': 'external-user',
            'GITHUBTOKEN': 'test-token',
            'PRNUMBER': '7',
            'GITHUB_ENV': self.env_file.name,
        })
    self.env_patcher.start()

  def tearDown(self):
    self.env_patcher.stop()
    os.unlink(self.env_file.name)

  def _read_env(self):
    with open(self.env_file.name, 'r', encoding='utf-8') as handle:
      return _parse_github_env(handle.read())

  @mock.patch('pr_helper.GithubHandler')
  def test_main_fails_closed_when_projects_path_is_none_or_empty(
      self, mock_handler_cls):
    """None or empty project lists must set IS_READY_FOR_MERGE=False."""
    for projects_value in (None, []):
      with open(self.env_file.name, 'w', encoding='utf-8'):
        pass
      handler = mock_handler_cls.return_value
      handler.is_author_internal_member.return_value = False
      handler.get_pr_author.return_value = 'external-user'
      handler.get_projects_path.return_value = projects_value

      pr_helper.main()
      env_vars = self._read_env()
      self.assertEqual(env_vars['IS_READY_FOR_MERGE'], 'False')
      self.assertEqual(env_vars['IS_INTERNAL'], 'False')
      self.assertIn('review manually', env_vars['MESSAGE'])

  @mock.patch('pr_helper.GithubHandler')
  def test_main_fails_closed_when_pr_modifies_non_project_files(
      self, mock_handler_cls):
    """Known maintainer touching non-project files requires manual review."""
    handler = mock_handler_cls.return_value
    handler.is_author_internal_member.return_value = False
    handler.get_pr_author.return_value = 'legit-user'
    handler.get_projects_path.return_value = ['projects/curl']
    handler.has_non_project_files.return_value = True
    handler.get_author_email.return_value = (True, 'maintainer@curl.se')
    handler.get_project_yaml.return_value = {
        'primary_contact': 'maintainer@curl.se',
    }

    pr_helper.main()
    env_vars = self._read_env()
    self.assertEqual(env_vars['IS_READY_FOR_MERGE'], 'False')
    self.assertIn('outside `projects/`', env_vars['MESSAGE'])

  @mock.patch('pr_helper.GithubHandler')
  def test_main_marks_ready_for_verified_project_only_pr(
      self, mock_handler_cls):
    """Verified maintainer modifying only their project gets Ready to merge."""
    handler = mock_handler_cls.return_value
    handler.is_author_internal_member.return_value = False
    handler.get_pr_author.return_value = 'legit-user'
    handler.get_projects_path.return_value = ['projects/curl']
    handler.has_non_project_files.return_value = False
    handler.get_author_email.return_value = (True, 'maintainer@curl.se')
    handler.get_project_yaml.return_value = {
        'primary_contact': 'maintainer@curl.se',
    }

    pr_helper.main()
    env_vars = self._read_env()
    self.assertEqual(env_vars['IS_READY_FOR_MERGE'], 'True')
    self.assertEqual(env_vars['IS_INTERNAL'], 'False')

  @mock.patch('pr_helper.GithubHandler')
  def test_main_fails_closed_when_project_count_exceeds_limit(
      self, mock_handler_cls):
    """PRs exceeding MAX_PROJECTS fail closed without per-project API fanout."""
    handler = mock_handler_cls.return_value
    handler.is_author_internal_member.return_value = False
    handler.get_pr_author.return_value = 'external-user'
    handler.get_projects_path.return_value = [
        f'projects/proj-{i}' for i in range(pr_helper.MAX_PROJECTS + 1)
    ]
    handler.has_non_project_files.return_value = False

    pr_helper.main()
    env_vars = self._read_env()
    self.assertEqual(env_vars['IS_READY_FOR_MERGE'], 'False')
    self.assertEqual(env_vars['IS_INTERNAL'], 'False')
    self.assertEqual(env_vars['MESSAGE'], pr_helper.TOO_MANY_PROJECTS_MESSAGE)
    handler.get_author_email.assert_not_called()
    handler.get_project_yaml.assert_not_called()

  @mock.patch('pr_helper.GithubHandler')
  def test_main_reports_non_project_files_when_project_count_exceeds_limit(
      self, mock_handler_cls):
    """Mixed PRs exceeding MAX_PROJECTS warn about both non-project and cap."""
    handler = mock_handler_cls.return_value
    handler.is_author_internal_member.return_value = False
    handler.get_pr_author.return_value = 'external-user'
    handler.get_projects_path.return_value = [
        f'projects/proj-{i}' for i in range(pr_helper.MAX_PROJECTS + 1)
    ]
    handler.has_non_project_files.return_value = True

    pr_helper.main()
    env_vars = self._read_env()
    self.assertEqual(env_vars['IS_READY_FOR_MERGE'], 'False')
    self.assertEqual(env_vars['IS_INTERNAL'], 'False')
    self.assertEqual(
        env_vars['MESSAGE'], pr_helper.NON_PROJECT_FILES_MESSAGE +
        pr_helper.TOO_MANY_PROJECTS_MESSAGE)
    handler.get_author_email.assert_not_called()
    handler.get_project_yaml.assert_not_called()

  @mock.patch('pr_helper.GithubHandler')
  def test_main_allows_exact_max_projects_limit(self, mock_handler_cls):
    """PRs touching exactly MAX_PROJECTS proceed normally."""
    handler = mock_handler_cls.return_value
    handler.is_author_internal_member.return_value = False
    handler.get_pr_author.return_value = 'legit-user'
    handler.get_projects_path.return_value = [
        f'projects/proj-{i}' for i in range(pr_helper.MAX_PROJECTS)
    ]
    handler.has_non_project_files.return_value = False
    handler.get_author_email.return_value = (True, 'maintainer@example.com')
    handler.get_project_yaml.return_value = {
        'primary_contact': 'maintainer@example.com',
    }

    pr_helper.main()
    env_vars = self._read_env()
    self.assertEqual(env_vars['IS_READY_FOR_MERGE'], 'True')
    self.assertEqual(env_vars['IS_INTERNAL'], 'False')
    self.assertEqual(handler.get_project_yaml.call_count,
                     pr_helper.MAX_PROJECTS)

  @mock.patch('pr_helper.requests.get')
  def test_main_survives_malformed_explicit_yaml_tags_in_pr(self, mock_get):
    """Malformed YAML tags in an untrusted PR do not crash before save_env."""
    for malformed_yaml in (b'a: !!bool bogus', b'a: !!int ""',
                           b'a: !!timestamp bogus'):
      with open(self.env_file.name, 'w', encoding='utf-8'):
        pass
      encoded_yaml = base64.b64encode(malformed_yaml).decode('ascii')
      mock_get.side_effect = [
          _FakeResponse(
              200,
              {'content': base64.b64encode(b'a,b,maintainer').decode('ascii')}),
          _FakeResponse(200, [{
              'filename': 'projects/newproj/project.yaml',
              'contents_url': 'https://api.github.com/newproj/yaml',
          }, {
              'filename': 'infra/helper.py',
              'contents_url': 'https://api.github.com/infra/helper.py',
          }]),
          _FakeResponse(200, {'email': 'external@example.com'}),
          _FakeResponse(404, {}),
          _FakeResponse(200, {'content': encoded_yaml}),
      ]
      pr_helper.main()
      env_vars = self._read_env()
      self.assertEqual(env_vars['IS_READY_FOR_MERGE'], 'False')
      self.assertEqual(env_vars['IS_INTERNAL'], 'False')
      self.assertIn('outside `projects/`', env_vars['MESSAGE'])
      self.assertIn('`main_repo` is missing', env_vars['MESSAGE'])


@mock.patch.dict(os.environ, {
    'PRAUTHOR': 'external-user',
    'GITHUBTOKEN': 'test-token',
    'PRNUMBER': '7',
})
class GithubResponseHandlingTest(unittest.TestCase):
  """Verify GithubHandler copes with empty or failing API responses."""

  @mock.patch('pr_helper.requests.get')
  def test_pull_request_number_for_commit_without_pr(self, mock_get):
    """A commit with no associated pull request returns None."""
    mock_get.return_value = _FakeResponse(200, [])
    self.assertIsNone(pr_helper.GithubHandler().get_pull_request_number('a'))

  @mock.patch('pr_helper.requests.get')
  def test_pull_request_number(self, mock_get):
    """The first associated pull request number is returned."""
    mock_get.return_value = _FakeResponse(200, [{'number': 123}])
    self.assertEqual(pr_helper.GithubHandler().get_pull_request_number('a'),
                     123)
    self.assertEqual(mock_get.call_args.kwargs['timeout'],
                     pr_helper.REQUEST_TIMEOUT_SECONDS)

  @mock.patch('pr_helper.requests.get')
  def test_pull_request_number_request_error(self, mock_get):
    """A network error returns None."""
    mock_get.side_effect = pr_helper.requests.Timeout()
    self.assertIsNone(pr_helper.GithubHandler().get_pull_request_number('a'))

  @mock.patch('pr_helper.requests.get')
  def test_author_email_with_no_commits(self, mock_get):
    """No public email and an empty commit list return (False, None)."""
    mock_get.side_effect = [
        _FakeResponse(200, {'email': None}),
        _FakeResponse(200, []),
    ]
    self.assertEqual(pr_helper.GithubHandler().get_author_email(),
                     (False, None))

  @mock.patch('pr_helper.requests.get')
  def test_author_email_request_error(self, mock_get):
    """A network error returns (False, None)."""
    mock_get.side_effect = pr_helper.requests.ConnectionError()
    self.assertEqual(pr_helper.GithubHandler().get_author_email(),
                     (False, None))

  @mock.patch('pr_helper.requests.get')
  def test_author_email_from_commit(self, mock_get):
    """The first commit's author email and verification flag are used."""
    mock_get.side_effect = [
        _FakeResponse(404),
        _FakeResponse(200, [{
            'commit': {
                'author': {
                    'email': 'user@example.com'
                },
                'verification': {
                    'verified': True
                }
            }
        }]),
    ]
    self.assertEqual(pr_helper.GithubHandler().get_author_email(),
                     (True, 'user@example.com'))

  @mock.patch('pr_helper.requests.get')
  def test_maintainers_request_error(self, mock_get):
    """A network error yields no maintainers instead of raising."""
    mock_get.side_effect = pr_helper.requests.Timeout()
    self.assertFalse(pr_helper.GithubHandler().is_author_internal_member())


if __name__ == '__main__':
  unittest.main()
