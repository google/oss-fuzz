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
"""Unit tests for check_base_os.py."""

import os
import shutil
import sys
import tempfile
import unittest

INFRA_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(INFRA_DIR)

# pylint: disable=wrong-import-position
from ci import check_base_os


class CheckBaseOsTest(unittest.TestCase):
  """Tests for check_base_os.check_project and FROM parsing helpers."""

  def _write_project(self, project_yaml=None, dockerfile=None):
    """Creates a temporary project directory with YAML and Dockerfile."""
    temp_dir = tempfile.mkdtemp()
    self.addCleanup(shutil.rmtree, temp_dir)
    if project_yaml is not None:
      with open(os.path.join(temp_dir, 'project.yaml'), 'w',
                encoding='utf-8') as file_handle:
        file_handle.write(project_yaml)
    if dockerfile is not None:
      with open(os.path.join(temp_dir, 'Dockerfile'), 'w',
                encoding='utf-8') as file_handle:
        file_handle.write(dockerfile)
    return temp_dir

  def test_valid_ubuntu_24_04_project(self):
    """Accepts matching ubuntu-24-04 project.yaml and Dockerfile tag."""
    project_dir = self._write_project(
        project_yaml='language: c++\nbase_os_version: ubuntu-24-04\n',
        dockerfile='FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04\n')
    self.assertEqual(check_base_os.check_project(project_dir), 0)

  def test_rejects_missing_base_os_version(self):
    """Rejects projects that omit base_os_version (implicit legacy)."""
    project_dir = self._write_project(
        project_yaml='language: c++\n',
        dockerfile='FROM gcr.io/oss-fuzz-base/base-builder:latest\n')
    self.assertEqual(check_base_os.check_project(project_dir), 1)

  def test_rejects_explicit_legacy_version(self):
    """Rejects projects explicitly requesting legacy base_os_version."""
    project_dir = self._write_project(
        project_yaml='language: c++\nbase_os_version: legacy\n',
        dockerfile='FROM gcr.io/oss-fuzz-base/base-builder:latest\n')
    self.assertEqual(check_base_os.check_project(project_dir), 1)

  def test_rejects_ubuntu_20_04_version(self):
    """Rejects projects targeting ubuntu-20-04."""
    project_dir = self._write_project(
        project_yaml='language: c++\nbase_os_version: ubuntu-20-04\n',
        dockerfile='FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-20-04\n')
    self.assertEqual(check_base_os.check_project(project_dir), 1)

  def test_rejects_untagged_dockerfile(self):
    """Rejects untagged FROM lines even when base_os_version is ubuntu-24-04."""
    project_dir = self._write_project(
        project_yaml='language: c++\nbase_os_version: ubuntu-24-04\n',
        dockerfile='FROM gcr.io/oss-fuzz-base/base-builder\n')
    self.assertEqual(check_base_os.check_project(project_dir), 1)

  def test_rejects_digest_pinned_dockerfile(self):
    """Rejects digest-pinned base-builder images without ubuntu-24-04 tag."""
    project_dir = self._write_project(
        project_yaml='language: c++\nbase_os_version: ubuntu-24-04\n',
        dockerfile='FROM gcr.io/oss-fuzz-base/base-builder@sha256:abcdef\n')
    self.assertEqual(check_base_os.check_project(project_dir), 1)

  def test_accepts_stage_alias_platform_and_inline_comment(self):
    """Parses FROM directives containing --platform, AS stage, and comments."""
    project_dir = self._write_project(
        project_yaml='language: rust\nbase_os_version: ubuntu-24-04\n',
        dockerfile=('FROM --platform=linux/amd64 '
                    'gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04 '
                    'as builder # build stage\n'))
    self.assertEqual(check_base_os.check_project(project_dir), 0)

  def test_accepts_multistage_with_external_first_stage(self):
    """Validates the OSS-Fuzz base image in multi-stage Dockerfiles."""
    project_dir = self._write_project(
        project_yaml='language: jvm\nbase_os_version: ubuntu-24-04\n',
        dockerfile=(
            'FROM ubuntu:questing-20250806 AS helper\n'
            'FROM gcr.io/oss-fuzz-base/base-builder-jvm:ubuntu-24-04\n'))
    self.assertEqual(check_base_os.check_project(project_dir), 0)

  def test_accepts_multistage_when_all_oss_fuzz_froms_match(self):
    """Accepts multi-stage Dockerfiles when every OSS-Fuzz FROM matches."""
    project_dir = self._write_project(
        project_yaml='language: go\nbase_os_version: ubuntu-24-04\n',
        dockerfile=('FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04\n'
                    'FROM gcr.io/oss-fuzz-base/base-builder-go:ubuntu-24-04\n'))
    self.assertEqual(check_base_os.check_project(project_dir), 0)

  def test_rejects_multistage_when_any_oss_fuzz_from_mismatches(self):
    """Fails if a later OSS-Fuzz base-image FROM line lacks ubuntu-24-04."""
    project_dir = self._write_project(
        project_yaml='language: go\nbase_os_version: ubuntu-24-04\n',
        dockerfile=('FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04\n'
                    'FROM gcr.io/oss-fuzz-base/base-builder-go\n'))
    self.assertEqual(check_base_os.check_project(project_dir), 1)

  def test_skips_disabled_project(self):
    """Skips validation for disabled projects."""
    project_dir = self._write_project(
        project_yaml='language: c++\ndisabled: true\n',
        dockerfile='FROM gcr.io/oss-fuzz-base/base-builder\n')
    self.assertEqual(check_base_os.check_project(project_dir), 0)

  def test_skips_project_without_dockerfile(self):
    """Skips validation for projects that do not define a Dockerfile."""
    project_dir = self._write_project(project_yaml='language: c++\n')
    self.assertEqual(check_base_os.check_project(project_dir), 0)


if __name__ == '__main__':
  unittest.main()
