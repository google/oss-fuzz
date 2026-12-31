# Base Images

This directory contains the base images used by OSS-Fuzz.

## Building

To build all images, run:

```bash
# run from project root
infra/base-images/all.sh
```

## Trial Builds for Testing Changes

When making changes to any of the base images, it's crucial to test them using the trial build system. This system is designed to build test versions of the images, identified by a `-testing` suffix, and use them to build a subset of OSS-Fuzz projects to ensure the changes don't cause regressions.

### Architecture Overview

The trial build system builds the supported Ubuntu base variant:
- `ubuntu-24-04` (based on `ubuntu-24-04.Dockerfile`)

When a trial build is triggered on a Pull Request that modifies files in `infra/base-images/`, the system builds all base images for the supported Ubuntu variant in Google Cloud Build (GCB) and tests them against a subset of OSS-Fuzz projects.

### How to Trigger a Trial Build

1.  Create a Pull Request with your changes to the base images.
2.  Once the PR is open, add a comment with the following command:
    ```
    /gcbrun trial_build.py all
    ```
3.  This command will be picked up by our CI system. It triggers a "coordinator" build, which spawns the Google Cloud Build job for the supported Ubuntu variant. You can monitor the progress of the build directly in the Google Cloud Build interface linked in your PR.

## Dependency Tree

The following diagram shows the dependency tree of the base images.

```mermaid
graph TD
    A[base-image] --> B(base-clang);
    B --> C(base-builder);
    C --> D(base-builder-go);
    C --> E(base-builder-javascript);
    C --> F(base-builder-jvm);
    C --> G(base-builder-python);
    C --> H(base-builder-ruby);
    C --> I(base-builder-rust);
    C --> J(base-builder-swift);
    C --> K(base-builder-fuzzbench);
    A --> L(base-runner);
    B --> L;
    C --> L;
    H --> L;
    L --> M(base-runner-debug);
```
