# ATTACK SURFACE — google/oss-fuzz `infra/`

## Threat model (from `SECURITY.md`)

OSS-Fuzz treats everything used to **build and run** fuzzers as trusted. Docker is *not* a
security boundary. A Dockerfile or build.sh running code inside a container is therefore by
design, not a finding.

The boundaries that remain meaningful are where *less-trusted* parties influence *more-trusted*
automation:

1. **External PR author → OSS-Fuzz's own GitHub automation.** This means `pull_request_target`
   jobs holding a write token and the labels/comments that guide maintainers.
2. **Fork PR contributor → a downstream project's ClusterFuzzLite/CIFuzz runs.** CIFuzz is
   consumed as a GitHub Action by third-party repositories.
3. **Project config author → presubmit/CI tooling** (robustness, not code execution).
4. **Fuzzer output → report generation** (SARIF and stack parsing).

## Component map

| Component | Entry point | Input source | Validation performed | Sensitive operation | Trust boundary | Existing tests | Failure modes found |
|---|---|---|---|---|---|---|---|
| `infra/pr_helper.py` | `.github/workflows/pr_helper.yml` (`pull_request_target`, `pull-requests: write`) | PR file list, PR commits (author email, signature flag), project.yaml from master and from the PR, user profile | Path regex, YAML size/depth/alias limits, URL sanitiser, GITHUB_ENV random delimiter, message truncation | Posts a comment and applies the **"Ready to merge"** label | (1) | `pr_helper_test.py` (mocked) | F1 crash, F2 substring auth, F7 IndexError, U1 (unverified), missing timeouts |
| `infra/presubmit.py` `ProjectYamlChecker` | `presubmit.yml` on PRs; `python infra/presubmit.py` | project.yaml in the PR | Section names, constants, email "looks valid" for `primary_contact` and `auto_ccs` only | Gate for merge | (3) | **None** | F5 crashes; `vendor_ccs` unvalidated; `disabled: "false"` skips all checks |
| CIFuzz GitHub filestore (`cifuzz/filestore/github_actions/`) | CIFuzz/CFLite actions in downstream repos | Artifact list from the GitHub API, artifact zips | Tar `filter='data'` and an absolute-path check; zipfile's built-in name sanitising | Download and extract builds, corpora, coverage; **execute** downloaded fuzz targets | (2) | `github_actions_test.py` | **F3** no provenance check |
| `cifuzz/clusterfuzz_deployment.py` | `run_fuzzers`, `build_fuzzers` | Filestore artifacts by predictable name | None beyond the filestore | `download_latest_build` feeds `is_crash_novel`; coverage feeds target pruning | (2) | Needs `distutils` (fails on Python ≥3.12; CI uses 3.11) | F3 impact paths |
| `cifuzz/sarif_utils.py` | `run_fuzzers` after a crash | Fuzzer stderr (stack trace) | `clusterfuzz.stacktraces` parser | Writes `results.sarif` for code-scanning upload | (4) | `sarif_utils_test.py` | F6 invalid `startLine` |
| `cifuzz/http_utils.py` | Filestore and OSS-Fuzz downloads | HTTP zip | `zipfile.extractall` strips `..` and absolute paths | Extraction to the workspace | (2) | `http_utils_test.py` | No size limit (zip bomb) — not tested, low priority |
| `infra/helper.py` | Local CLI | Project name, Dockerfile, CLI args | Project-name regex, length | `docker run -v` mounts, build | Local user (trusted) | `helper_test.py` | **F4** WORKDIR mis-parse |
| `infra/build/functions/*` | Cloud Build triggers | Merged project.yaml and Dockerfile | Reviewed in PRs | Cloud Build steps | Merged code is trusted | Many `_test.py` | Not audited in depth (needs GCP) |
| `infra/build/functions/project_sync.py` | Cloud Function | Zip of the repository from GitHub | `zipfile.extractall` | Sync project configs | Trusted source | `project_sync_test.py` | Not audited in depth |
| `base-images/base-runner/*.py` | Inside runner containers | Fuzzer output, coverage | — | Reports | Inside the container (not a boundary) | Partial | Out of scope by threat model |
| `experimental/mcp`, `experimental/agent-skills` | Experimental tooling | LLM/tool input | — | subprocess / Docker | Experimental | Partial | Not audited (time) |

## Data flows of interest

```
PR (external author) ──GitHub API──▶ pr_helper.get_pr_files ─▶ _extract_project_path (robust; fuzzed)
                                 └─▶ get_author_email ─(author email + verified flag; U1)─┐
master project.yaml ─▶ _parse_project_yaml (robust; fuzzed) ─▶ is_known_contributor ◀────┘ (F1, F2)
                                                              └─▶ GITHUB_ENV ─▶ label "Ready to merge"

fork PR workflow ──upload-artifact "cifuzz-build-address-<sha>"──▶ repo-wide artifact list
later trusted run ─▶ find_artifact(name) (F3: first match) ─▶ download+extract ─▶ is_crash_novel executes it
```
