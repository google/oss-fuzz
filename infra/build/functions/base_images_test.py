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
"""Unit tests for base_images.py."""

import os
import sys
import unittest
from unittest import mock

import yaml

FUNCTIONS_DIR = os.path.dirname(__file__)
OSS_FUZZ_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(FUNCTIONS_DIR)))
sys.path.append(FUNCTIONS_DIR)

# pylint: disable=wrong-import-position
import base_images

TEST_BUILD_STAMP = '20261130120000'


class BaseImagesTest(unittest.TestCase):
  """Tests base image configuration, lifecycle tags, and manifest push order."""

  def test_default_version_is_ubuntu_24_04(self):
    """Verifies Ubuntu 24.04 is the default and Ubuntu 20.04 stays supported."""
    self.assertEqual(base_images.DEFAULT_VERSION, 'ubuntu-24-04')
    self.assertEqual(base_images.SUPPORTED_VERSIONS,
                     ('ubuntu-20-04', 'ubuntu-24-04'))

  def test_default_version_tags_include_version_v1_and_latest(self):
    """Default version images receive :ubuntu-24-04, :v1, and :latest tags."""
    config = base_images.ImageConfig(name='base-builder',
                                     version='ubuntu-24-04')
    self.assertEqual(
        config.dockerfile_path,
        os.path.join('infra', 'base-images', 'base-builder',
                     'ubuntu-24-04.Dockerfile'))
    self.assertEqual(config.final_tag, 'ubuntu-24-04')
    self.assertEqual(config.full_image_tags, [
        'gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04',
        'gcr.io/oss-fuzz-base/base-builder:v1',
        'gcr.io/oss-fuzz-base/base-builder:latest',
    ])

  def test_non_default_version_tags_only_version(self):
    """Non-default version images only receive their versioned tag."""
    config = base_images.ImageConfig(name='base-builder',
                                     version='ubuntu-20-04')
    self.assertEqual(config.final_tag, 'ubuntu-20-04')
    self.assertEqual(config.full_image_tags, [
        'gcr.io/oss-fuzz-base/base-builder:ubuntu-20-04',
    ])

  def test_lifecycle_tag_helpers(self):
    """Formats version and architecture infrastructure lifecycle tags."""
    self.assertEqual(
        base_images.get_lifecycle_tag('ubuntu-24-04', TEST_BUILD_STAMP),
        'infrastructure-public-image-ubuntu-24-04-20261130120000')
    self.assertEqual(
        base_images.get_arch_lifecycle_tag('ubuntu-24-04', 'amd64',
                                           TEST_BUILD_STAMP),
        'infrastructure-public-image-ubuntu-24-04-amd64-20261130120000')

  def test_get_base_image_steps_tags_only_non_manifest_images(self):
    """Non-manifest builds get lifecycle tags; manifest images defer them."""
    images = [
        base_images.ImageConfig(name='base-image', version='ubuntu-24-04'),
        base_images.ImageConfig(name='base-builder', version='ubuntu-24-04'),
    ]
    lifecycle_tag = base_images.get_lifecycle_tag('ubuntu-24-04',
                                                  TEST_BUILD_STAMP)
    steps = base_images.get_base_image_steps(images,
                                             lifecycle_tag=lifecycle_tag)

    base_image_args = steps[1]['args']
    self.assertIn(
        f'gcr.io/oss-fuzz-base/base-image:{lifecycle_tag}',
        base_image_args,
    )
    for expected_tag in ('ubuntu-24-04', 'v1', 'latest'):
      self.assertIn(f'gcr.io/oss-fuzz-base/base-image:{expected_tag}',
                    base_image_args)
    base_builder_args = steps[2]['args']
    self.assertNotIn(
        f'gcr.io/oss-fuzz-base/base-builder:{lifecycle_tag}',
        base_builder_args,
    )

  def test_manifest_steps_push_lifecycle_tags_before_active_tags(self):
    """Pushes child and manifest-list lifecycle tags before active tags."""
    image = 'gcr.io/oss-fuzz-base/base-builder'
    steps = base_images.get_image_push_architecture_manifest_steps(
        image, 'ubuntu-24-04', build_stamp=TEST_BUILD_STAMP)
    push_args = [
        step['args'] for step in steps if step['args'][:1] == ['push'] or
        step['args'][:2] == ['manifest', 'push']
    ]
    expected_push_args = [
        [
            'push',
            f'{image}:infrastructure-public-image-ubuntu-24-04-amd64-'
            f'{TEST_BUILD_STAMP}',
        ],
        ['push', f'{image}:ubuntu-24-04-manifest-amd64'],
        [
            'push',
            f'{image}:infrastructure-public-image-ubuntu-24-04-arm64v8-'
            f'{TEST_BUILD_STAMP}',
        ],
        ['push', f'{image}:ubuntu-24-04-manifest-arm64v8'],
        [
            'manifest',
            'push',
            f'{image}:infrastructure-public-image-ubuntu-24-04-'
            f'{TEST_BUILD_STAMP}',
        ],
        ['manifest', 'push', f'{image}:ubuntu-24-04'],
    ]
    self.assertEqual(push_args, expected_push_args)

  def _assert_version_lifecycle_pushes(self, version, manifest_tags, steps,
                                       images_to_push):
    """Asserts every image pushes its lifecycle tag before any active tag."""
    lifecycle_tag = base_images.get_lifecycle_tag(version, TEST_BUILD_STAMP)
    push_steps = {
        step['args'][1]: step for step in steps if step['args'][:1] == ['push']
    }
    for image_def in base_images.BASE_IMAGE_DEFS:
      image_name = image_def['name']
      if image_name in base_images.MANIFEST_IMAGE_NAMES:
        continue
      expected_image = f'gcr.io/oss-fuzz-base/{image_name}:{lifecycle_tag}'
      self.assertIn(expected_image, push_steps)
      self.assertIn('waitFor', push_steps[expected_image])
      self.assertNotIn(expected_image, images_to_push)

    manifest_pushes = [
        step['args'][2]
        for step in steps
        if step['args'][:2] == ['manifest', 'push']
    ]
    for target_tag in manifest_tags:
      target_lifecycle_tag = base_images.get_lifecycle_tag(
          target_tag, TEST_BUILD_STAMP)
      for manifest_name in base_images.MANIFEST_IMAGE_NAMES:
        self.assertNotIn(f'gcr.io/oss-fuzz-base/{manifest_name}:{target_tag}',
                         images_to_push)
        for arch in (base_images.AMD64_ARCH_SUFFIX,
                     base_images.ARM64_ARCH_SUFFIX):
          arch_tag = base_images.get_arch_lifecycle_tag(target_tag, arch,
                                                        TEST_BUILD_STAMP)
          self.assertIn(f'gcr.io/oss-fuzz-base/{manifest_name}:{arch_tag}',
                        push_steps)
        self.assertLess(
            manifest_pushes.index(
                f'gcr.io/oss-fuzz-base/{manifest_name}:{target_lifecycle_tag}'),
            manifest_pushes.index(
                f'gcr.io/oss-fuzz-base/{manifest_name}:{target_tag}'),
        )

  @mock.patch('base_images.get_build_stamp', return_value=TEST_BUILD_STAMP)
  @mock.patch('base_images.run_build')
  def test_base_builder_triggers_expected_versions_and_lifecycle_order(
      self, mock_run_build, _):
    """Pushes lifecycle tags before active tags without clobbering manifests."""
    base_images.base_builder(None, None)
    self.assertEqual(mock_run_build.call_count,
                     len(base_images.SUPPORTED_VERSIONS))

    calls_by_version = {
        call.kwargs['build_version']: call
        for call in mock_run_build.call_args_list
    }
    self.assertEqual(set(calls_by_version.keys()),
                     {'ubuntu-20-04', 'ubuntu-24-04'})

    u20_steps, u20_images = calls_by_version['ubuntu-20-04'].args[:2]
    self.assertIn('gcr.io/oss-fuzz-base/base-image:ubuntu-20-04', u20_images)
    self.assertIn('gcr.io/oss-fuzz-base/base-builder-go:ubuntu-20-04',
                  u20_images)
    self.assertNotIn('gcr.io/oss-fuzz-base/base-image:v1', u20_images)
    self.assertNotIn('gcr.io/oss-fuzz-base/base-image:latest', u20_images)
    self.assertEqual(len(u20_images), len(set(u20_images)))
    self._assert_version_lifecycle_pushes('ubuntu-20-04', ['ubuntu-20-04'],
                                          u20_steps, u20_images)

    u24_steps, u24_images = calls_by_version['ubuntu-24-04'].args[:2]
    for expected_tag in ('ubuntu-24-04', 'v1', 'latest'):
      self.assertIn(f'gcr.io/oss-fuzz-base/base-image:{expected_tag}',
                    u24_images)
      self.assertIn(f'gcr.io/oss-fuzz-base/base-clang:{expected_tag}',
                    u24_images)
      self.assertIn(f'gcr.io/oss-fuzz-base/base-builder-go:{expected_tag}',
                    u24_images)
      self.assertIn(f'gcr.io/oss-fuzz-base/base-runner-debug:{expected_tag}',
                    u24_images)
      self.assertNotIn(f'gcr.io/oss-fuzz-base/base-clang-full:{expected_tag}',
                       u24_images)
      self.assertNotIn(f'gcr.io/oss-fuzz-base/indexer:{expected_tag}',
                       u24_images)
    self.assertEqual(len(u24_images), len(set(u24_images)))
    self._assert_version_lifecycle_pushes('ubuntu-24-04',
                                          ['ubuntu-24-04', 'v1', 'latest'],
                                          u24_steps, u24_images)

  @mock.patch('base_images.get_build_stamp', return_value=TEST_BUILD_STAMP)
  @mock.patch('base_images.run_build')
  def test_no_push_skips_lifecycle_and_manifest_pushes(self, mock_run_build, _):
    """Ensures no_push=True omits docker push and manifest push steps."""
    base_images.base_builder(None, None, no_push=True)
    self.assertEqual(mock_run_build.call_count, 2)
    for call in mock_run_build.call_args_list:
      steps = call.args[0]
      self.assertTrue(call.kwargs['no_push'])
      for step in steps:
        self.assertNotEqual(step['args'][:1], ['push'])
        self.assertNotEqual(step['args'][:1], ['manifest'])

  def test_cifuzz_cloudbuild_pushes_lifecycle_tags_before_images(self):
    """Verifies cifuzz Cloud Build pushes lifecycle tags before active ones."""
    config_path = os.path.join(OSS_FUZZ_ROOT, 'infra', 'cifuzz',
                               'cloudbuild.yaml')
    with open(config_path, encoding='utf-8') as file_handle:
      config = yaml.safe_load(file_handle)

    push_targets = [
        step['args'][1]
        for step in config['steps']
        if step['args'][:1] == ['push']
    ]
    self.assertEqual(len(push_targets), 5)
    for target in push_targets:
      self.assertIn(f':{base_images.LIFECYCLE_TAG_PREFIX}-', target)
      self.assertNotIn(target, config['images'])

    expected_repos = {image.split(':', 1)[0] for image in config['images']}
    pushed_repos = {target.split(':', 1)[0] for target in push_targets}
    self.assertEqual(pushed_repos, expected_repos)

  def test_fuzz_introspector_webapp_cloudbuild_pushes_lifecycle_first(self):
    """Verifies fuzz-introspector-webapp pushes lifecycle tag before latest."""
    config_path = os.path.join(OSS_FUZZ_ROOT, 'infra', 'build',
                               'fuzz-introspector-webapp', 'cloudbuild.yaml')
    with open(config_path, encoding='utf-8') as file_handle:
      config = yaml.safe_load(file_handle)

    push_targets = [
        step['args'][1]
        for step in config['steps']
        if step['args'][:1] == ['push']
    ]
    self.assertEqual(push_targets, [
        'gcr.io/oss-fuzz-base/fuzz-introspector-webapp:'
        'infrastructure-public-image-$BUILD_ID',
        'gcr.io/oss-fuzz-base/fuzz-introspector-webapp',
    ])


if __name__ == '__main__':
  unittest.main()
