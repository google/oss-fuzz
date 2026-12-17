# FUZZING PLAN — google/oss-fuzz `infra/`

## Completed in this audit

All harnesses are in `security-audit/harnesses/`. They use Atheris 3.1.0 on Python 3.13.18 and run in
"triage mode": exceptions are bucketed by (type, innermost infra frame), and one input per bucket
is saved under `security-audit/crashes/<target>/`, so fuzzing continues past the first crash.

| Harness | Target | Seeds | Duration | Execs | Coverage (edges) | Distinct buckets |
|---|---|---|---|---|---|---|
| `fuzz_presubmit_project_yaml.py` | `presubmit.ProjectYamlChecker.do_checks` | 56 real `projects/*/project.yaml` | 301 s | 473,913 | 1,039 | 3 (→ F5) |
| `fuzz_pr_helper.py` | `_parse_project_yaml` + `is_known_contributor`, `_sanitize_repo_url`, `_extract_project_path` (with invariants) | none | 301 s | 1,589,090 | 1,146 | 0 |
| `fuzz_sarif.py` | `sarif_utils.get_sarif_data` (no exception; `startLine >= 1`) | 5 real stack traces from `cifuzz/test_data` | 301 s | 40,993 | 314 | 0 (F6 found by a targeted probe instead) |

### Interpreting the negative results

- **pr_helper:** About 1.6M executions found no exception or invariant violation in the URL
  sanitiser, the path extractor or the hardened YAML loader. Those three functions look robust.
  F1 was not found by this harness because it requires a specific key layout that byte mutation
  rarely builds from empty seeds. It was reproduced directly instead.
- **SARIF:** Throughput is low (~130 exec/s) because the `clusterfuzz` stack parser is regex-heavy.
  Five minutes is not enough to call it clean.

## Recommended next steps (priority order)

1. **SARIF / stack parsing, longer run (≥1 h)** with a structure-aware generator for ASan, MSan,
   UBSan and libFuzzer frames. Check the invariants: no exception; `startLine >= 1`; `uri` is
   relative and has no `..`; output validates against the official SARIF schema
   (`security-audit/../sarif_schema/schema.json`).
2. **pr_helper end-to-end with a fake GitHub API:** a stateful harness that fuzzes the *JSON
   responses* (PR files, commits, contents, pulls) rather than only the parsers. Invariants: never
   raises, and `IS_READY_FOR_MERGE` is True only if a whole-address, list-member match or a
   history match exists. This would have found F1 and F7 automatically.
3. **presubmit with a structure-aware YAML generator** (Hypothesis `st.recursive` over
   dict/list/scalar with the real section names) to reach type-confusion paths beyond the top level.
4. **`get_coverage.py` / `FilesystemCoverage`:** fuzz the coverage JSON summary (attacker-plantable
   via F3). Invariants: no exception, and file paths stay within the repository.
5. **`helper.workdir_from_lines`:** differential test against a real Dockerfile parser (e.g.
   `dockerfile-parse`, or BuildKit via `docker build --check` once a daemon is available) over all
   1,418 project Dockerfiles plus mutated variants.
6. **`http_utils.download_and_unpack_zip` / `_extract_tar_archive`:** resource limits (zip bombs,
   huge member counts, symlink/hardlink members). Tar uses `filter='data'`; zip has no size cap.

## Commands

```bash
cd security-audit/harnesses && mkdir -p ../work/presubmit ../work/pr_helper ../work/sarif
. ../../venv/bin/activate
python fuzz_presubmit_project_yaml.py ../work/presubmit ../corpus/project_yaml -max_total_time=300 -max_len=4096 -rss_limit_mb=2048
python fuzz_pr_helper.py ../work/pr_helper -max_total_time=300 -max_len=4096 -rss_limit_mb=2048
python fuzz_sarif.py ../work/sarif ../corpus/sarif -max_total_time=300 -max_len=16384 -rss_limit_mb=2048
```
