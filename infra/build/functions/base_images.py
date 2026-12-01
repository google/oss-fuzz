# Copyright 2020 Google Inc.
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
"""Cloud function to build base images on Google Cloud Builder.

This script can be run locally for testing or deployment purposes. By default,
it performs a real build. To perform a dry run, use the '--dry-run' flag. To
prevent images from being pushed to the registry, use '--no-push'.

Example:
  python3 infra/build/functions/base_images.py --dry-run
"""
from collections.abc import Sequence
import logging
import os
import sys
import time

import google.auth

import build_lib

BASE_PROJECT = 'oss-fuzz-base'
IMAGE_NAME_PREFIX = f'gcr.io/{BASE_PROJECT}/'
MAJOR_TAG = 'v1'
LATEST_TAG = 'latest'
LIFECYCLE_TAG_PREFIX = 'infrastructure-public-image'
DOCKER_BUILDER_IMAGE = 'gcr.io/cloud-builders/docker'
MANIFEST_IMAGE_NAMES = ('base-builder', 'base-runner')
AMD64_ARCH_SUFFIX = 'amd64'
ARM64_ARCH_SUFFIX = 'arm64v8'
BUILD_STAMP_FORMAT = '%Y%m%d%H%M%S'
TIMEOUT = '21600'  # 6 hours

SUPPORTED_VERSIONS = ('ubuntu-20-04', 'ubuntu-24-04')

DEFAULT_VERSION = 'ubuntu-24-04'

# Defines the dependency graph for base images.
IMAGE_DEPENDENCIES = {
    'base-clang': ['base-image'],
    'base-clang-full': ['base-clang'],
    'base-builder': ['base-clang'],
    'base-builder-go': ['base-builder'],
    'base-builder-javascript': ['base-builder'],
    'base-builder-jvm': ['base-builder'],
    'base-builder-python': ['base-builder'],
    'base-builder-ruby': ['base-builder'],
    'base-builder-rust': ['base-builder'],
    'base-builder-swift': ['base-builder'],
    'base-runner': ['base-image', 'base-builder', 'base-builder-ruby'],
    'base-runner-debug': ['base-runner'],
    'indexer': ['base-clang-full'],
}


class ImageConfig:
  """Configuration for a specific base image version."""
  name: str
  version: str
  path: str
  dockerfile_path: str
  build_args: Sequence[str] | None

  def __init__(self,
               name: str,
               version: str,
               path: str | None = None,
               build_args: Sequence[str] | None = None):
    self.name = name
    self.version = version
    self.path = path if path else self._get_default_path()
    self.dockerfile_path = self._resolve_dockerfile()
    self.build_args = build_args

  def _get_default_path(self) -> str:
    """Returns the default path to the image's build directory."""
    if self.name == 'indexer':
      return os.path.join('infra', 'indexer')
    return os.path.join('infra', 'base-images', self.name)

  def _resolve_dockerfile(self) -> str:
    """Resolves the path to the Dockerfile.

    Prefers a version-specific one if it exists, otherwise falling back to the
    legacy Dockerfile.
    """
    if self.version != 'legacy':
      versioned_dockerfile = os.path.join(self.path,
                                          f'{self.version}.Dockerfile')
      logging.info('Using versioned Dockerfile: %s', versioned_dockerfile)
      return versioned_dockerfile

    legacy_dockerfile = os.path.join(self.path, 'Dockerfile')
    logging.info('Using legacy Dockerfile: %s', legacy_dockerfile)
    return legacy_dockerfile

  @property
  def final_tag(self) -> str:
    """Returns the primary version tag for the image."""
    return MAJOR_TAG if self.version == 'legacy' else self.version

  @property
  def full_image_name_with_tag(self) -> str:
    """Returns the full GCR image name with the primary version tag."""
    return f'{IMAGE_NAME_PREFIX}{self.name}:{self.final_tag}'

  @property
  def full_image_tags(self) -> list[str]:
    """Returns all GCR image tags to apply and push for this image version."""
    tags = [self.full_image_name_with_tag]
    if self.version == DEFAULT_VERSION:
      for alias_tag in (MAJOR_TAG, LATEST_TAG):
        alias_name = f'{IMAGE_NAME_PREFIX}{self.name}:{alias_tag}'
        if alias_name not in tags:
          tags.append(alias_name)
    return tags


# Definitions of the base images to be built.
BASE_IMAGE_DEFS = [
    {
        'name': 'base-image'
    },
    {
        'name': 'base-clang'
    },
    {
        'name': 'base-clang-full',
        'path': 'infra/base-images/base-clang',
        'build_args': ('FULL_LLVM_BUILD=1',)
    },
    {
        'name': 'indexer'
    },
    {
        'name': 'base-builder'
    },
    {
        'name': 'base-builder-go'
    },
    {
        'name': 'base-builder-javascript'
    },
    {
        'name': 'base-builder-jvm'
    },
    {
        'name': 'base-builder-python'
    },
    {
        'name': 'base-builder-ruby'
    },
    {
        'name': 'base-builder-rust'
    },
    {
        'name': 'base-builder-swift'
    },
    {
        'name': 'base-runner'
    },
    {
        'name': 'base-runner-debug'
    },
]


def get_build_stamp() -> str:
  """Returns a UTC timestamp string identifying a single build run."""
  return time.strftime(BUILD_STAMP_FORMAT, time.gmtime())


def get_lifecycle_tag(target_tag: str, build_stamp: str) -> str:
  """Returns the infrastructure lifecycle tag for one image version build."""
  return f'{LIFECYCLE_TAG_PREFIX}-{target_tag}-{build_stamp}'


def get_arch_lifecycle_tag(target_tag: str, arch_suffix: str,
                           build_stamp: str) -> str:
  """Returns the infrastructure lifecycle tag for a single-arch child image."""
  return f'{LIFECYCLE_TAG_PREFIX}-{target_tag}-{arch_suffix}-{build_stamp}'


def get_docker_tag_step(source_image: str, target_image: str) -> dict:
  """Returns a Cloud Build step that tags a local Docker image."""
  return {
      'name': DOCKER_BUILDER_IMAGE,
      'args': ['tag', source_image, target_image],
  }


def get_docker_push_step(image_tag: str,
                         step_id: str | None = None,
                         wait_for: Sequence[str] | None = None) -> dict:
  """Returns a Cloud Build step that pushes a single Docker image tag."""
  step: dict = {
      'name': DOCKER_BUILDER_IMAGE,
      'args': ['push', image_tag],
  }
  if step_id:
    step['id'] = step_id
  if wait_for:
    step['waitFor'] = list(wait_for)
  return step


def _get_manifest_create_and_push_steps(
    manifest_tag: str, arm64_manifest_image: str,
    amd64_manifest_image: str) -> list[dict]:
  """Returns steps to create and push one multi-architecture manifest list."""
  return [
      {
          'name':
              DOCKER_BUILDER_IMAGE,
          'args': [
              'manifest', 'create', manifest_tag, '--amend',
              arm64_manifest_image, '--amend', amd64_manifest_image
          ],
      },
      {
          'name': DOCKER_BUILDER_IMAGE,
          'args': ['manifest', 'push', manifest_tag],
      },
  ]


def _build_image_steps_with_ids(
    images: Sequence[ImageConfig],
    lifecycle_tag: str | None = None) -> tuple[list[dict], dict[str, str]]:
  """Returns build steps and a map of image names to build step IDs."""
  steps = [build_lib.get_git_clone_step()]
  build_ids = {}

  for image_config in images:
    tags = list(image_config.full_image_tags)
    if lifecycle_tag and image_config.name not in MANIFEST_IMAGE_NAMES:
      tags.append(f'{IMAGE_NAME_PREFIX}{image_config.name}:{lifecycle_tag}')

    dockerfile_path = os.path.join('oss-fuzz', image_config.dockerfile_path)
    step = build_lib.get_docker_build_step(tags,
                                           image_config.path,
                                           dockerfile_path=dockerfile_path,
                                           build_args=image_config.build_args)

    dependencies = IMAGE_DEPENDENCIES.get(image_config.name, [])
    wait_for = [build_ids[dep] for dep in dependencies if dep in build_ids]
    if wait_for:
      step['waitFor'] = wait_for

    build_ids[image_config.name] = step['id']
    steps.append(step)

  return steps, build_ids


def get_base_image_steps(images: Sequence[ImageConfig],
                         lifecycle_tag: str | None = None) -> list[dict]:
  """Returns build steps for a given list of image configurations."""
  steps, _ = _build_image_steps_with_ids(images, lifecycle_tag=lifecycle_tag)
  return steps


def get_lifecycle_push_steps(images: Sequence[ImageConfig],
                             build_ids: dict[str, str],
                             lifecycle_tag: str) -> list[dict]:
  """Returns explicit push steps for non-manifest image lifecycle tags."""
  steps = []
  for image_config in images:
    if image_config.name in MANIFEST_IMAGE_NAMES:
      continue
    lifecycle_image = f'{IMAGE_NAME_PREFIX}{image_config.name}:{lifecycle_tag}'
    steps.append(
        get_docker_push_step(lifecycle_image,
                             step_id=f'push-lifecycle-{image_config.name}',
                             wait_for=[build_ids[image_config.name]]))
  return steps


def run_build(steps: list[dict],
              images_to_push: list[str],
              build_version: str,
              tags: list[str] | None = None,
              dry_run: bool = False,
              no_push: bool = False):
  """Executes a build in GCB and pushes the resulting images.

  Alternatively, prints the configuration if in dry_run mode.
  """
  if dry_run:
    print(
        '--------------------------------------------------------------------')
    print(f'DRY RUN FOR VERSION: {build_version}')
    print(
        '--------------------------------------------------------------------')
    print(f'Images to push: {images_to_push}')
    print(f'Push enabled: {not no_push}')
    print('Build steps:')
    for step in steps:
      print(f"  - {step['name']}: {' '.join(step['args'])}")
    print(
        '--------------------------------------------------------------------\n'
    )
    return

  images_for_gcb = images_to_push
  if no_push:
    logging.info('"--no-push" flag detected. Skipping push to registry.')
    images_for_gcb = []

  credentials, _ = google.auth.default()
  body_overrides = {
      'images': images_for_gcb,
      'options': {
          'machineType': 'E2_HIGHCPU_32'
      },
  }
  build_tags = ['base-image-build', f'version-{build_version}']
  if tags:
    build_tags.extend(tags)

  build_info = build_lib.run_build('',
                                   steps,
                                   credentials,
                                   BASE_PROJECT,
                                   TIMEOUT,
                                   body_overrides,
                                   build_tags,
                                   use_build_pool=False)

  if build_info:
    build_id = build_info.get('id')
    log_url = build_info.get('logUrl')
    logging.info('Successfully triggered build %s for version %s.', build_id,
                 build_version)
    logging.info('Build logs are available at: %s', log_url)
  else:
    logging.error('Failed to trigger build for version %s.', build_version)


def get_images_architecture_manifest_steps(target_tag: str,
                                           build_stamp: str | None = None
                                          ) -> list[dict]:
  """Returns steps for creating and pushing a multi-architecture manifest.

  The manifest is for the base-builder and base-runner images with a
  specific tag.
  """
  images = [f'{IMAGE_NAME_PREFIX}{name}' for name in MANIFEST_IMAGE_NAMES]
  steps = []
  for image in images:
    steps.extend(
        get_image_push_architecture_manifest_steps(image,
                                                   target_tag,
                                                   build_stamp=build_stamp))
  return steps


def get_image_push_architecture_manifest_steps(image: str,
                                               target_tag: str,
                                               build_stamp: str | None = None
                                              ) -> list[dict]:
  """Returns steps for pushing a manifest pointing to ARM64/AMD64 versions."""
  amd64_source_image = f'{image}:{target_tag}'
  arm64_source_image = f'{image}-testing-arm'
  manifest_tag = f'{image}:{target_tag}'
  amd64_manifest_image = f'{image}:{target_tag}-manifest-{AMD64_ARCH_SUFFIX}'
  arm64_manifest_image = f'{image}:{target_tag}-manifest-{ARM64_ARCH_SUFFIX}'

  steps = []
  if build_stamp:
    amd64_lifecycle_tag = get_arch_lifecycle_tag(target_tag, AMD64_ARCH_SUFFIX,
                                                 build_stamp)
    amd64_lifecycle_image = f'{image}:{amd64_lifecycle_tag}'
    steps.extend([
        get_docker_tag_step(amd64_source_image, amd64_lifecycle_image),
        get_docker_push_step(amd64_lifecycle_image),
    ])

  steps.extend([
      get_docker_tag_step(amd64_source_image, amd64_manifest_image),
      get_docker_push_step(amd64_manifest_image),
      {
          'name': DOCKER_BUILDER_IMAGE,
          'args': ['pull', arm64_source_image],
      },
  ])

  if build_stamp:
    arm64_lifecycle_tag = get_arch_lifecycle_tag(target_tag, ARM64_ARCH_SUFFIX,
                                                 build_stamp)
    arm64_lifecycle_image = f'{image}:{arm64_lifecycle_tag}'
    steps.extend([
        get_docker_tag_step(arm64_source_image, arm64_lifecycle_image),
        get_docker_push_step(arm64_lifecycle_image),
    ])

  steps.extend([
      get_docker_tag_step(arm64_source_image, arm64_manifest_image),
      get_docker_push_step(arm64_manifest_image),
  ])

  if build_stamp:
    manifest_lifecycle_tag = get_lifecycle_tag(target_tag, build_stamp)
    manifest_lifecycle_image = f'{image}:{manifest_lifecycle_tag}'
    steps.extend(
        _get_manifest_create_and_push_steps(manifest_lifecycle_image,
                                            arm64_manifest_image,
                                            amd64_manifest_image))

  steps.extend(
      _get_manifest_create_and_push_steps(manifest_tag, arm64_manifest_image,
                                          amd64_manifest_image))
  return steps


def get_manifest_tags(version: str) -> list[str]:
  """Returns the tags that should receive multi-architecture manifest lists."""
  manifest_tags = [version]
  if version == DEFAULT_VERSION:
    for alias_tag in (MAJOR_TAG, LATEST_TAG):
      if alias_tag not in manifest_tags:
        manifest_tags.append(alias_tag)
  return manifest_tags


def base_builder(event, context, dry_run: bool = False, no_push: bool = False):
  """Cloud function entry point.

  Triggers parallel base image builds for each supported Ubuntu version.
  """
  del event, context
  logging.basicConfig(level=logging.INFO)
  build_stamp = get_build_stamp()

  for version in SUPPORTED_VERSIONS:
    logging.info('Starting build for version: %s', version)

    lifecycle_tag = get_lifecycle_tag(version, build_stamp)
    manifest_tags = get_manifest_tags(version)
    manifest_image_tags = {
        f'{IMAGE_NAME_PREFIX}{name}:{tag}' for name in MANIFEST_IMAGE_NAMES
        for tag in manifest_tags
    }

    version_images = [
        ImageConfig(version=version, **def_args) for def_args in BASE_IMAGE_DEFS
    ]
    steps, build_ids = _build_image_steps_with_ids(version_images,
                                                   lifecycle_tag=lifecycle_tag)
    images_to_push = [
        tag for img in version_images for tag in img.full_image_tags
        if tag not in manifest_image_tags
    ]

    if not no_push:
      steps.extend(
          get_lifecycle_push_steps(version_images, build_ids, lifecycle_tag))
      for target_tag in manifest_tags:
        logging.info('Adding multi-architecture manifest steps for tag: %s',
                     target_tag)
        steps.extend(
            get_images_architecture_manifest_steps(target_tag,
                                                   build_stamp=build_stamp))

    logging.info('Triggering GCB build for version: %s', version)
    run_build(steps,
              images_to_push,
              build_version=version,
              dry_run=dry_run,
              no_push=no_push)


if __name__ == '__main__':
  is_dry_run = '--dry-run' in sys.argv
  no_push = '--no-push' in sys.argv
  base_builder(None, None, dry_run=is_dry_run, no_push=no_push)
