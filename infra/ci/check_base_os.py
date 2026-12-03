# Copyright 2025 Google LLC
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
"""CI check ensuring project.yaml base_os_version matches Dockerfile FROM."""

import os
import re
import sys
import yaml

SUPPORTED_VERSIONS = ('ubuntu-24-04',)

BASE_OS_TO_DOCKER_TAG = {
    'ubuntu-24-04': 'ubuntu-24-04',
}

OSS_FUZZ_BASE_PREFIX = 'gcr.io/oss-fuzz-base/'
FROM_DIRECTIVE_PATTERN = re.compile(r'^\s*FROM\s+(.+)$', re.IGNORECASE)


def load_project_config(project_yaml_path):
  """Loads and returns the parsed project.yaml mapping, or an empty dict."""
  if not os.path.exists(project_yaml_path):
    return {}
  with open(project_yaml_path, encoding='utf-8') as file_handle:
    config = yaml.safe_load(file_handle)
  return config if isinstance(config, dict) else {}


def parse_from_image_ref(line):
  """Extracts the image reference token from a Dockerfile FROM instruction."""
  match = FROM_DIRECTIVE_PATTERN.match(line)
  if not match:
    return None

  directive_body = match.group(1).split('#', 1)[0].strip()
  for token in directive_body.split():
    if token.startswith('--'):
      continue
    return token
  return None


def extract_docker_tag(image_ref):
  """Returns the tag portion of an image ref, or None if missing or pinned."""
  if not image_ref or '@' in image_ref:
    return None

  last_slash = image_ref.rfind('/')
  last_colon = image_ref.rfind(':')
  if last_colon <= last_slash:
    return None

  tag = image_ref[last_colon + 1:].strip()
  return tag or None


def collect_target_from_refs(dockerfile_path):
  """Returns OSS-Fuzz base image refs from a Dockerfile, or the first FROM."""
  all_refs = []
  oss_fuzz_refs = []
  with open(dockerfile_path, encoding='utf-8') as file_handle:
    for line in file_handle:
      image_ref = parse_from_image_ref(line)
      if not image_ref:
        continue
      all_refs.append(image_ref)
      if image_ref.startswith(OSS_FUZZ_BASE_PREFIX):
        oss_fuzz_refs.append(image_ref)

  if oss_fuzz_refs:
    return oss_fuzz_refs
  return all_refs[:1]


def validate_base_os_version(project_path, config):
  """Returns a valid base_os_version or None after logging an error."""
  base_os_version = config.get('base_os_version')
  if not base_os_version:
    print(
        f'Error: {project_path}/project.yaml must specify '
        f'"base_os_version: {SUPPORTED_VERSIONS[0]}". '
        'Legacy Ubuntu 20.04 is no longer supported for new or modified '
        'projects.',
        file=sys.stderr)
    return None

  if base_os_version not in SUPPORTED_VERSIONS:
    supported = ', '.join(SUPPORTED_VERSIONS)
    print(
        f'Error: base_os_version "{base_os_version}" in {project_path} is not '
        f'supported. Supported versions: {supported}.',
        file=sys.stderr)
    return None

  return base_os_version


def validate_dockerfile_tags(project_path, dockerfile_path, base_os_version):
  """Checks that all target Dockerfile FROM refs match base_os_version."""
  expected_tag = BASE_OS_TO_DOCKER_TAG[base_os_version]
  target_refs = collect_target_from_refs(dockerfile_path)
  if not target_refs:
    print(f'Error: No FROM instruction found in {dockerfile_path}.',
          file=sys.stderr)
    return False

  for image_ref in target_refs:
    dockerfile_tag = extract_docker_tag(image_ref)
    if dockerfile_tag != expected_tag:
      print(
          f'Error: Mismatch found in {project_path}.\n'
          f'  - project.yaml (base_os_version): "{base_os_version}" '
          f'(expects Dockerfile tag "{expected_tag}")\n'
          f'  - Dockerfile FROM image: "{image_ref}" '
          f'(parsed tag: "{dockerfile_tag or ""}")\n'
          f'Please update the Dockerfile FROM line to use tag '
          f'"{expected_tag}".',
          file=sys.stderr)
      return False

  return True


def check_project(project_path):
  """Validates base_os_version and Dockerfile FROM tags for a single project."""
  project_yaml_path = os.path.join(project_path, 'project.yaml')
  dockerfile_path = os.path.join(project_path, 'Dockerfile')

  config = load_project_config(project_yaml_path)
  if config.get('disabled', False):
    print(f'Skipping disabled project: {project_path}')
    return 0

  if not os.path.exists(dockerfile_path):
    print(f'Skipping project without Dockerfile: {project_path}')
    return 0

  base_os_version = validate_base_os_version(project_path, config)
  if not base_os_version:
    return 1

  if not validate_dockerfile_tags(project_path, dockerfile_path,
                                  base_os_version):
    return 1

  expected_tag = BASE_OS_TO_DOCKER_TAG[base_os_version]
  print(f'Success: {project_path} is consistent '
        f'(base_os_version: "{base_os_version}", '
        f'Dockerfile tag: "{expected_tag}").')
  return 0


def main(argv=None):
  """CLI entrypoint checking base_os_version consistency for a project path."""
  args = sys.argv[1:] if argv is None else argv
  if not args:
    print(f'Usage: {sys.argv[0]} <project_path>', file=sys.stderr)
    return 1
  return check_project(args[0])


if __name__ == '__main__':
  sys.exit(main())
