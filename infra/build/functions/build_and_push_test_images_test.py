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
"""Unit tests for build_and_push_test_images.py."""

import os
import sys
import unittest
from unittest import mock

FUNCTIONS_DIR = os.path.dirname(__file__)
sys.path.append(FUNCTIONS_DIR)

# pylint: disable=wrong-import-position
import build_and_push_test_images

TEST_BUILD_STAMP = '20261130120000'


class BuildAndPushTestImagesTest(unittest.TestCase):
  """Tests lifecycle tagging for test base images."""

  def test_get_lifecycle_test_image_name_strips_existing_tag(self):
    """Appends the lifecycle tag onto the test image repository."""
    self.assertEqual(
        build_and_push_test_images.get_lifecycle_test_image_name(
            'gcr.io/oss-fuzz-base/base-image-testing:latest',
            'ubuntu-24-04',
            TEST_BUILD_STAMP,
        ),
        'gcr.io/oss-fuzz-base/base-image-testing:'
        'infrastructure-public-image-ubuntu-24-04-20261130120000',
    )

  @mock.patch('base_images.get_build_stamp', return_value=TEST_BUILD_STAMP)
  @mock.patch('build_and_push_test_images.push_image')
  @mock.patch('build_and_push_test_images.build_image')
  def test_build_and_push_image_pushes_lifecycle_tag_first(
      self, mock_build_image, mock_push_image, _):
    """Pushes the infrastructure lifecycle tag before the test image tag."""
    build_and_push_test_images.build_and_push_image('base-image',
                                                    'testing-ubuntu-24-04',
                                                    version='ubuntu-24-04')

    expected_test_image = 'gcr.io/oss-fuzz-base/base-image-testing-ubuntu-24-04'
    expected_lifecycle_image = (
        f'{expected_test_image}:'
        f'infrastructure-public-image-ubuntu-24-04-{TEST_BUILD_STAMP}')
    mock_build_image.assert_called_once_with(
        'base-image',
        [
            'gcr.io/oss-fuzz-base/base-image:ubuntu-24-04',
            expected_test_image,
            expected_lifecycle_image,
        ],
        'gcr.io/oss-fuzz-base/base-image:ubuntu-24-04',
        'ubuntu-24-04',
    )
    self.assertEqual(
        [call.args[0] for call in mock_push_image.call_args_list],
        [expected_lifecycle_image, expected_test_image],
    )

  @mock.patch('base_images.get_build_stamp', return_value=TEST_BUILD_STAMP)
  @mock.patch('build_and_push_test_images.wait_for_build_and_report_summary',
              return_value=True)
  @mock.patch('build_and_push_test_images._run_cloudbuild',
              return_value='build-123')
  def test_gcb_build_pushes_lifecycle_tags_in_steps_before_images(
      self, mock_run_cloudbuild, _, __):
    """GCB test image build pushes lifecycle tags before images field."""
    result = build_and_push_test_images.gcb_build_and_push_images(
        'testing-ubuntu-24-04', version_tag='ubuntu-24-04')
    self.assertTrue(result)

    build_body = mock_run_cloudbuild.call_args.args[0]
    steps = build_body['steps']
    images = build_body['images']
    push_steps = {
        step['args'][1]: step for step in steps if step['args'][:1] == ['push']
    }
    expected_lifecycle = (
        'gcr.io/oss-fuzz-base/base-image-testing-ubuntu-24-04:'
        f'infrastructure-public-image-ubuntu-24-04-{TEST_BUILD_STAMP}')
    self.assertIn(expected_lifecycle, push_steps)
    self.assertEqual(push_steps[expected_lifecycle]['waitFor'],
                     ['build-base-image-ubuntu-24-04'])
    self.assertNotIn(expected_lifecycle, images)
    self.assertIn('gcr.io/oss-fuzz-base/base-image-testing-ubuntu-24-04',
                  images)


if __name__ == '__main__':
  unittest.main()
