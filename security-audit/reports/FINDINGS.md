# FINDINGS — google/oss-fuzz infra audit

Audited commit: `660b8f3b2fbba0e04e9e2c54f7b2c9000b6bb6c7` (fork `rohanmoholkar/oss-fuzz`, master).
All affected files were compared on 2026-12-17 against `google/oss-fuzz@master`
(raw.githubusercontent.com) and are **byte-identical**, so none of these are fixed upstream.
Whether any is already *reported* could not be checked (see REPRODUCIBILITY.md, "Limits").

Classification key: **Confirmed security weakness** (crosses a trust boundary, reproduced locally),
**Confirmed functional bug**, **Reliability issue**, **Unverified suspicion**.
Severity is a qualitative judgement with the reasoning given. No CVSS scores or CVEs are claimed.

> Disclosure note: F3 (and U1 if confirmed) should be reported privately via
> https://g.co/vulnz (per `SECURITY.md`), not as public GitHub issues.

| ID | Title | Class | Severity | Confidence |
|----|-------|-------|----------|------------|
| F3 | CIFuzz/ClusterFuzzLite downloads artifacts without checking which run produced them | Confirmed security weakness (local); GitHub-side preconditions not tested live | Medium | High (code path) / Medium (end-to-end) |
| F2 | pr_helper substring-matches contributor email when `vendor_ccs` is a string | Confirmed logic flaw, latent | Low–Medium | High |
| F4 | `helper.py` mounts local source at a literal `/src/${SRC}/...` path for 34 projects | Confirmed functional bug | Low–Medium | High |
| F1 | pr_helper crashes on `vendor_ccs:` (null), which 7 live projects use | Confirmed functional bug | Low | High |
| F6 | CIFuzz writes SARIF with `startLine: 0`, which fails the official SARIF schema | Confirmed functional bug | Low | High |
| F5 | presubmit `ProjectYamlChecker` crashes on 7 malformed project.yaml shapes | Reliability issue | Low | High |
| F7 | pr_helper `get_pull_request_number` raises IndexError when the API returns `[]` | Reliability issue | Low | High (code) / unknown frequency |
| U1 | pr_helper trusts `verification.verified` as proof of the *author* email | Unverified suspicion | (Medium if confirmed) | Low–Medium |

---

## F3 — Artifact selection ignores provenance (cross-run artifact poisoning)

- **Severity:** Medium (conditional on deployment; see impact)
- **Confidence:** High that the code selects artifacts without provenance checks (reproduced). Medium on end-to-end exploitability: it relies on two GitHub behaviours I did not exercise live. (1) A `pull_request` run from a fork can upload artifacts. (2) `GET /repos/{o}/{r}/actions/artifacts` lists them repo-wide, newest first.
- **Affected component:** CIFuzz / ClusterFuzzLite, GitHub Actions filestore
- **Affected files / functions:**
  - `infra/cifuzz/filestore/github_actions/github_api.py` — `find_artifact()` (line ~93)
  - `infra/cifuzz/filestore/github_actions/__init__.py` — `_raw_download_artifact()`, `_download_artifact()`
  - Consumers: `infra/cifuzz/clusterfuzz_deployment.py` `ClusterFuzzLite.download_latest_build()`, `download_corpus()`, `get_coverage()`; `infra/cifuzz/fuzz_target.py` `is_crash_novel()`
- **Affected version:** 660b8f3 (identical upstream)
- **Root cause:** `find_artifact()` returns the first non-expired artifact whose `name` matches. It does not check `workflow_run.head_repository_id`, `head_branch` or `event`, nor the producing workflow. The code's own TODO says even recency is not guaranteed. Artifact names are predictable: builds are `cifuzz-build-{sanitizer}-{commit_sha}` (SHAs of the public default branch), corpora are `cifuzz-corpus-{target_name}`, and coverage is `cifuzz-coverage-latest`.
- **Input conditions:** A repository uses ClusterFuzzLite with the GitHub filestore and runs workflows on `pull_request` from forks. An attacker opens a fork PR whose workflow uploads an artifact with one of those names.
- **Reproduction steps:** `python repro/f3_artifact_selection.py`. Only HTTP is mocked; the real `GithubActionsFilestore.download_build()` → `find_artifact()` → zip → tar extraction runs.
- **Minimal test case:** two artifacts with the same name. The first (newest) has `workflow_run.head_repository_id` set to the fork's ID and the second comes from `main`.
- **Observed:** `download_build ok = True`; the extracted `my_fuzzer` contains `echo FROM-FORK-PR`.
- **Expected:** Only artifacts from trusted runs are considered: same repository (`head_repository_id == repository_id`), default branch, push/schedule/workflow_dispatch events. If several match, the newest by `created_at` wins.
- **Security impact (as evidenced in code):**
  - *Crash-detection suppression:* `is_crash_novel()` runs the downloaded "previous build" against each new crash. A planted target that always "reproduces" makes every crash look pre-existing, so CIFuzz passes PRs that introduce crashes.
  - *Execution of planted binaries* inside later CIFuzz jobs of the victim repository, including runs on the default branch.
  - *Corpus/coverage poisoning:* planted `coverage-latest` data steers `remove_unaffected_fuzz_targets()`, and planted corpora feed batch fuzzing, which re-uploads them.
  - `SECURITY.md` treats build/run *inputs* as trusted. This finding is about a different boundary: an untrusted fork contributor influencing later trusted runs of a downstream repository.
- **Suggested remediation:** Filter on `workflow_run.head_repository_id == workflow_run.repository_id` and `head_branch == default branch`. Prefer artifacts from an allow-listed workflow/event, sort by `created_at` descending, and log the chosen run ID. Consider integrity metadata, such as a digest recorded by the trusted uploader.
- **Regression test:** `regression_tests/findings_regression.py::test_f3_artifact_from_fork_run_is_not_selected`

## F2 — Substring match on string-valued `vendor_ccs` / `auto_ccs`

- **Severity:** Low–Medium. It auto-applies the "Ready to merge" label and posts a comment saying the author "(verified) is either the primary contact or is in the CCs list". A human still merges.
- **Confidence:** High (reproduced). **Latent:** no current `projects/*/project.yaml` has a string-valued `vendor_ccs`/`auto_ccs` (checked all 1,418 files).
- **Affected files / functions:** `infra/pr_helper.py` `is_known_contributor()` (lines 116–120); `infra/presubmit.py` `ProjectYamlChecker.check_valid_emails()` (192–206), which never validates `vendor_ccs`.
- **Root cause:** `email in content.get('vendor_ccs', [])` is a substring test when the value is a `str`. Presubmit validates neither the type nor the contents of `vendor_ccs`, so `vendor_ccs: "a@x.com, b@y.com"` passes CI.
- **Input conditions:** The project.yaml on master has a string `vendor_ccs`. The PR author's GitHub public email (or signed-commit email; see U1) is a substring of it, for example `e@example.com` against `alice@example.com`.
- **Reproduction:** `python repro/f2_vendor_ccs_substring.py`
- **Observed:** presubmit `do_checks() -> True`. `is_known_contributor` returns True for `'e@example.com'`, `'@'` and `'a'`. `_evaluate_project(...)` returns `(..., True)`, which is the ready-to-merge decision.
- **Expected:** Presubmit rejects non-list or invalid `vendor_ccs`. pr_helper requires `list` values and compares whole addresses, normalised to lower case.
- **Suggested remediation:** In pr_helper, `ccs = content.get(k) or []; if not isinstance(ccs, list): ccs = []`, then compare with `email.lower() in {c.lower() for c in ccs if isinstance(c, str)}`. In presubmit, validate `vendor_ccs` the same way as `auto_ccs` and require list type.
- **Regression tests:** `test_f2_string_vendor_ccs_is_not_substring_matched[*]`, `test_f2_presubmit_rejects_non_list_vendor_ccs`

## F1 — pr_helper crashes on `vendor_ccs:` (null)

- **Severity:** Low. It fails closed: no label is applied, but reviewers also get no comment.
- **Confidence:** High; deterministic.
- **Affected:** `infra/pr_helper.py` `is_known_contributor()` line 119
- **Root cause:** `dict.get('vendor_ccs', [])` returns `None` when the key exists with a null value, and `email in None` raises `TypeError`.
- **Live data affected:** `projects/{jsoup,xz-java,jfreechart,jline3,jsonp-api,jxls,args4j}/project.yaml` all contain a bare `vendor_ccs:`.
- **Input conditions:** A non-maintainer opens a PR touching one of those projects, and the resolved author email is non-empty and not the `primary_contact`.
- **Reproduction:** `python repro/f1_vendor_ccs_none.py`. It uses the real `projects/jsoup/project.yaml` bytes through `_parse_project_yaml`.
- **Observed stack trace:**
  ```
  File "infra/pr_helper.py", line 217, in _evaluate_project
    if email and is_known_contributor(content_dict, email):
  File "infra/pr_helper.py", line 119, in is_known_contributor
    email in content.get('vendor_ccs', []) or
  TypeError: argument of type 'NoneType' is not iterable
  ```
- **Expected:** Returns False and continues to the contributor-history checks.
- **Remediation:** Same as F2 (`or []` plus a type check).
- **Regression test:** `test_f1_null_vendor_ccs_does_not_crash`

## F4 — `helper.py` mis-parses `WORKDIR ${SRC}/…`, `$WORK`, `$GOPATH`, lowercase `workdir`

- **Severity:** Low–Medium (correctness). `helper.py build_fuzzers <project> <local_source>` and `shell <project> <local_source>` silently build the image's bundled checkout, not the developer's local tree. A developer can believe a fix was fuzz-tested when it was not.
- **Confidence:** High.
- **Affected:** `infra/helper.py` `workdir_from_lines()` (≈600) and `WORKDIR_REGEX` (81); used at ≈746 (`build_fuzzers_impl`) and ≈1627 (`shell`)
- **Root cause:** Only the literal `$SRC` is substituted. `${SRC}`, `$WORK` and `$GOPATH` are left as text, then treated as relative and joined under `/src`. The regex is also case-sensitive, while Dockerfile instructions are not.
- **Live data affected:** 34 projects, including apache-poi, apache-axis2, aspectj, cglib, hibernate-orm, golang-protobuf, config-validator, alembic and draco. The list is produced by the script in REPRODUCIBILITY.md.
- **Reproduction:** `python repro/f4_workdir_mount.py apache-poi`. It patches out only Docker calls and captures the `docker run` mount arguments.
- **Observed:**
  - `apache-poi` (`WORKDIR ${SRC}/poi`) → `-v <local>:/src/${SRC}/poi`
  - `golang-protobuf` (`WORKDIR $GOPATH/src/google.golang.org/protobuf`) → `-v <local>:/src/$GOPATH/src/google.golang.org/protobuf`
  - Control `libpng` (`WORKDIR libpng`) → `-v <local>:/src/libpng`, which is correct
- **Expected:** `/src/poi`. Unknown variables should produce an explicit error rather than a silent wrong mount.
- **Remediation:** Handle `${SRC}` and `${WORK}` alongside `$SRC`, make matching case-insensitive (`re.I`), and fail loudly if `$` remains after substitution. Alternatively, query the built image: `docker image inspect -f '{{.Config.WorkingDir}}'` gives the resolved WORKDIR exactly.
- **Regression test:** `test_f4_workdir_variable_forms[*]`. The `$SRC` case is a passing control.

## F6 — CIFuzz SARIF with `region.startLine: 0`

- **Severity:** Low. Downstream effect on GitHub code-scanning upload was not verified.
- **Confidence:** High; checked against the official OASIS SARIF 2.1.0 schema.
- **Affected:** `infra/cifuzz/sarif_utils.py` `get_error_source_info()` (`int(frame.fileline or 1)`)
- **Root cause:** `'0' or 1` evaluates to `'0'`, so `int('0')` gives 0. llvm-symbolizer emits `:0` for compiler-generated or unknown lines. The code also catches only `TypeError`, not `ValueError`.
- **Reproduction:** `python repro/f6_sarif_startline.py`
- **Observed:** `('lib/parse.c', 0)`; schema validation reports `0 is less than the minimum of 1 at runs/0/results/0/locations/0/physicalLocation/region/startLine`.
- **Expected:** `max(1, int(...))`, with `ValueError` also caught.
- **Regression test:** `test_f6_sarif_start_line_is_at_least_one`

## F5 — presubmit `ProjectYamlChecker` crashes instead of reporting errors

- **Severity:** Low. Presubmit fails with a traceback rather than an actionable message, so it is fail-closed. No test file exists for this class.
- **Confidence:** High. Found by Atheris (3 buckets) and extended by manual cases.
- **Affected:** `infra/presubmit.py` lines 140 (`is_disabled`), 164 and 172–174 (`check_project_yaml_constants`), and 205 (`check_valid_emails`)
- **Reproduction:** `python repro/f5_presubmit_crashes.py`. Saved fuzzer inputs are in `crashes/presubmit/`.
- **Observed:**

  | Input | Exception @ line |
  |---|---|
  | empty file | `AttributeError: 'NoneType' object has no attribute 'get'` @140 |
  | `- a` (top-level list) | `AttributeError: 'list' ...` @140 |
  | `sanitizers:` (null) | `TypeError: 'NoneType' object is not iterable` @164 |
  | `sanitizers: [{}]` | `IndexError` @174 |
  | `auto_ccs: [null]` / `[5]` | `TypeError` @205 |
  | `primary_contact: 5` | `TypeError` @205 |
- **Related validation gaps (no crash):**
  - `vendor_ccs` is never validated (enables F2).
  - `disabled: "false"` (a string) is truthy and skips *all* checks, including section-name validation.
- **Remediation:** Check that `self.data` is a dict, check types per section, and call `error()` instead of raising.
- **Regression test:** `test_f5_presubmit_reports_error_instead_of_crashing[*]`

## F7 — `get_pull_request_number` IndexError on empty list

- **Severity:** Low (reliability; the workflow step fails).
- **Affected:** `infra/pr_helper.py` line 459, and the same pattern at 403–404 (`get_author_email`: `commits_response.json()[0]`)
- **Root cause:** `GET /commits/{sha}/pulls` legitimately returns `200 []` for commits not associated with a PR. The code indexes `[0]` without checking.
- **Reproduction:** `python repro/f7_empty_pulls.py` (mocked HTTP 200 `[]`) → `IndexError: list index out of range`.
- **Frequency:** unknown. Upstream history is almost entirely squash-merged PRs.
- **Remediation:** `prs = resp.json(); return prs[0]['number'] if isinstance(prs, list) and prs else None`. Also add `timeout=` to the `requests.get` calls at 393, 399, 455 and 501, which have none.

## U1 — Unverified: signed-commit "verified" flag used to vouch for the author email

- **Status:** Unverified suspicion. **Not tested live**, because doing so means creating commits and PRs on GitHub, which this audit's rules exclude.
- **Code evidence:** `get_author_email()` (pr_helper.py 399–405) takes `commit.author.email` and `commit.verification.verified` from the PR's first commit. `_evaluate_project()` returns ready=True when that email matches `primary_contact`/CCs **and** `verified` is True.
- **Hypothesis:** GitHub's verification attests that the signature is valid for the *committer* identity. If the author field is not covered, an external contributor could sign with their own key, set the author email to a project's primary contact, and get the "(verified) is the primary contact" comment plus the "Ready to merge" label.
- **How a maintainer can confirm:** In a private scratch repository, create a commit signed by account A with committer = A's verified email and author = an email A does not own. Push it, open a PR, and inspect `GET /repos/{o}/{r}/pulls/{n}/commits` → `[0].commit.verification` and `[0].commit.author.email`. If `verified: true`, the hypothesis holds.
- **Suggested hardening, regardless:** Compare against the *committer* email or, better, the GitHub account's verified emails. Better still, decide authorship from the PR author's GitHub login and never from commit metadata.

## Minor / cosmetic

- `pr_helper.py` line 202: `GITHUB_URL = 'https://github.com/'` is followed by `f'{GITHUB_URL}/{OWNER}'`, which produces `https://github.com//google/oss-fuzz/...` in PR comments. Whether GitHub serves it could not be checked: both URLs returned 403 through this environment's proxy.
- `get_maintainers()` reads `line.split(',')[2]`, so a blank line in `MAINTAINERS.csv` would raise IndexError. The file currently has no trailing newline, so this is not triggered today. The header value "Github Username" is also added as a maintainer; this is harmless because it contains a space.
