# SECURITY AUDIT — google/oss-fuzz (`infra/`)

**Commit:** `660b8f3` (identical to upstream master for every affected file) · **Date:** 2026-12-17
**Companion docs:** FINDINGS.md · ATTACK_SURFACE.md · FUZZING_PLAN.md · REPRODUCIBILITY.md

## 1. Reconnaissance summary

- **What it is:** OSS-Fuzz's infrastructure plus about 1,418 per-project build configs
  (`projects/<name>/{project.yaml, Dockerfile, build.sh}`).
- **Languages:** Python for all infrastructure (`infra/`, ~36k LoC). Shell and Dockerfiles for
  base images and projects. A small JS uploader in CIFuzz. Project harnesses are in
  C/C++/Rust/Go/Java/Python/JS.
- **Architecture:**
  - `helper.py` is the local CLI that drives Docker.
  - `presubmit.py` and `ci/` are the PR checks.
  - `pr_helper.py` is a `pull_request_target` bot that comments on PRs and applies a "Ready to merge" label.
  - `cifuzz/` is the CIFuzz / ClusterFuzzLite GitHub Action that downstream repositories run.
  - `build/functions/` holds the Cloud Build / Cloud Functions production pipeline.
  - `base-images/` holds the builder and runner images.
- **Threat model (`SECURITY.md`):** build and run inputs are trusted, and Docker is not a boundary.
  This audit therefore focused on the places where a *less-trusted* party influences *more-trusted*
  automation (ATTACK_SURFACE.md §Threat model).
- **Existing hardening seen:** pr_helper already caps YAML size and depth, rejects aliases,
  sanitises URLs, and uses a random GITHUB_ENV delimiter. CIFuzz tar extraction uses
  `filter='data'`.
- **Highest-priority opportunities identified:** the pr_helper authorization logic, CIFuzz
  artifact provenance, presubmit robustness (no tests at all), and fuzzer-output → SARIF.

## 2. Results

Seven confirmed issues and one unverified suspicion; full detail is in FINDINGS.md.

| ID | Issue | Class | Severity |
|---|---|---|---|
| F3 | CIFuzz/CFLite picks the first artifact by name with no provenance check. A fork PR can plant builds, corpora or coverage that later trusted runs download and execute, which also suppresses new-crash detection. | Security weakness (code path confirmed; GitHub preconditions untested live) | **Medium** |
| F2 | pr_helper does a substring email match when `vendor_ccs` is a string, and presubmit allows that. It can auto-label "Ready to merge". | Logic flaw, latent | Low–Medium |
| F4 | `helper.py` mounts the local source at a literal `/src/${SRC}/…` path for 34 projects, silently building the wrong code. | Functional bug | Low–Medium |
| F1 | pr_helper crashes on `vendor_ccs:` (null), which 7 live projects use. | Functional bug | Low |
| F6 | SARIF with `startLine: 0` is invalid per the OASIS schema. | Functional bug | Low |
| F5 | presubmit crashes on 7 malformed project.yaml shapes, and `vendor_ccs` is never validated. | Reliability | Low |
| F7 | pr_helper raises IndexError on an empty `/commits/{sha}/pulls` result; several requests have no timeouts. | Reliability | Low |
| U1 | The commit-signature `verified` flag may not cover the *author* email that pr_helper trusts. | **Unverified** | (Medium if true) |

**Not found:** no memory-safety issues. The audited code is pure Python, and C/C++ project
harnesses could not be run without a Docker daemon. Fuzzing found no path traversal in
pr_helper's path or URL handling, and tar/zip extraction is traversal-safe.

## 3. Untested high-risk components

1. `infra/presubmit.py` `ProjectYamlChecker`: no test file exists. F5 and the F2 gap live here.
2. `cifuzz/filestore/github_actions/github_api.find_artifact`: tests cover name matching only,
   with nothing on duplicates or provenance (F3).
3. `cifuzz/clusterfuzz_deployment.py`: its test module cannot import on Python ≥3.12 (`distutils`),
   so it will silently stop running when CI moves off 3.11.
4. `pr_helper.get_author_email`, `get_pull_request_number` and `get_maintainers`: no tests for
   empty, odd-shaped or failing API responses (F7, U1).
5. `helper.workdir_from_lines`: tests cover only `$SRC` and relative forms (F4).
6. `cifuzz/http_utils.download_and_unpack_zip`: no size or entry limits.
7. `cifuzz/get_coverage.FilesystemCoverage`: parses JSON that F3 makes attacker-plantable.

## 4. Prioritized fixes

1. **F3:** In `find_artifact`, require `workflow_run.head_repository_id == repository_id` and the
   default branch, then choose the newest by `created_at`. Report privately via g.co/vulnz first.
2. **U1 (verify, then fix):** Decide authorship from the PR author's GitHub login and verified
   account emails, never from commit author metadata.
3. **F1 + F2:** In `is_known_contributor`, normalise each CC field to a `list[str]` (`or []`,
   `isinstance` check) and do a case-insensitive whole-address match. In presubmit, validate
   `vendor_ccs` like `auto_ccs`.
4. **F5:** Make `ProjectYamlChecker` type-safe (dict top level, typed sections, `error()` instead of
   raising), treat only a boolean `True` as `disabled`, and add `presubmit_test.py`. The cases in
   `regression_tests/findings_regression.py` are a ready starting point.
5. **F4:** Substitute `${SRC}`/`${WORK}`, match case-insensitively, and error out if `$` remains.
   Alternatively, read `Config.WorkingDir` from the built image.
6. **F7:** Guard the `[0]` indexing and add `timeout=` to every `requests.get` in pr_helper.
7. **F6:** Use `max(1, int(fileline))` and catch `ValueError`.
8. Replace the `distutils` dependency in the CIFuzz test path.

## 5. Methodology

1. Reconnaissance of the repository layout, docs, workflows and git history.
2. Attack-surface mapping by trust boundary.
3. Manual source review of the boundary-crossing code.
4. Atheris campaigns with invariant checks and exception bucketing, plus targeted probes.
5. Each suspected issue was reproduced with a standalone script and checked against real
   repository data where possible: the 1,418 project.yaml files, all Dockerfiles, and the official
   SARIF schema.
6. Upstream diff to confirm the issues are unfixed.
7. Regression tests written for each finding.

No repository files outside `security-audit/` were modified, nothing was pushed, and nothing was sent to
upstream or to any GitHub or Google service beyond read-only fetches of public files.
