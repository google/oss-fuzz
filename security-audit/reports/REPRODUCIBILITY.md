# REPRODUCIBILITY

## Environment

| Item | Value |
|---|---|
| Commit audited | `660b8f3b2fbba0e04e9e2c54f7b2c9000b6bb6c7` (fork `rohanmoholkar/oss-fuzz`, master) |
| Upstream comparison | `pr_helper.py`, `presubmit.py`, `helper.py` and `cifuzz/filestore/github_actions/github_api.py` byte-identical to `google/oss-fuzz@master` on 2026-12-17 |
| OS | Linux 6.18.44 (cloud container) |
| Python | 3.13.18 (CI uses 3.11) |
| Packages | atheris 3.1.0, pytest 7.1.2, PyYAML 6.0.2, requests 2.28.0, clusterfuzz 2.5.9, jsonschema 4.26.0, hypothesis 6.177.1 |
| Docker | CLI 29.9.3 present, **no daemon** |
| SARIF schema | OASIS `sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json` |

Apart from this `security-audit/` directory, no repository files were modified. Everything lives in the repository under
`security-audit/`:

```
security-audit/
  repro/             f1..f7 standalone reproducers
  regression_tests/  findings_regression.py (pytest; fails today, passes once fixed)
  harnesses/         Atheris harnesses + triage.py
  corpus/            seed inputs (evolved corpora and fuzzer logs not committed)
  crashes/           one saved input per exception bucket
  reports/           these documents
```

## Setup

```bash
python3 -m venv /path/to/venv
```

```bash
. /path/to/venv/bin/activate && pip install -r infra/ci/requirements.txt -r infra/cifuzz/requirements.txt atheris jsonschema
```

## Baseline

```bash
cd infra && python -m pytest -q -W ignore pr_helper_test.py cifuzz/filestore/github_actions/ cifuzz/sarif_utils_test.py cifuzz/get_coverage_test.py cifuzz/http_utils_test.py
```

Result: **85 passed**. `cifuzz/clusterfuzz_deployment_test.py` fails to import on Python 3.13
(`ModuleNotFoundError: distutils`). This is environmental: CI pins 3.11.

## Reproducers (each deterministic; run from the repository root with the venv active)

| Finding | Command | Expected output today |
|---|---|---|
| F1 | `python R/repro/f1_vendor_ccs_none.py` | `TypeError: argument of type 'NoneType' is not iterable` at pr_helper.py:119, exit 1 |
| F2 | `python R/repro/f2_vendor_ccs_substring.py` | presubmit `True`; `is_known_contributor('e@example.com') -> True`; `_evaluate_project` → `(..., True)` |
| F3 | `python R/repro/f3_artifact_selection.py` | `extracted my_fuzzer: ... echo FROM-FORK-PR` |
| F4 | `python R/repro/f4_workdir_mount.py apache-poi` | `['<tmp>:/src/${SRC}/poi']` (control: `libpng` → `/src/libpng`) |
| F5 | `python R/repro/f5_presubmit_crashes.py` | 7 `CRASH` lines; `vendor_ccs` and `disabled: "false"` accepted |
| F6 | `python R/repro/f6_sarif_startline.py` | `('lib/parse.c', 0)`; schema error `0 is less than the minimum of 1` |
| F7 | `python R/repro/f7_empty_pulls.py` | `IndexError: list index out of range` at pr_helper.py:459 |
| all | `python -m pytest -q -W ignore R/regression_tests/findings_regression.py` | `16 failed, 1 passed` (the pass is the `$SRC` control) |

`R` = `security-audit`

List of projects affected by F4 (34): alembic, apache-axis2, apache-commons-bcel,
apache-commons-beanutils, apache-poi, aspectj, cglib, config-validator, draco, eclipse-equinox,
golang-protobuf, hibernate-orm, htmlunit, jaxb, jmh, jopt-simple, jsch, jsonpath, jstl-api, maven,
netty, nimbus-jwt, okhttp, osgi, prometheus, reload4j, rhino, rxjava, spicy, spring-cloud-config,
spring-cloud-netflix, stax, struts, xnio-api.

Projects affected by F1 (7): jsoup, xz-java, jfreechart, jline3, jsonp-api, jxls, args4j.

## Limits and blockers (stated, not worked around)

- **No Docker daemon.** Real `helper.py build_fuzzers` runs, project builds and libFuzzer/ASan
  campaigns against project fuzzers could not be executed. F4 was shown by capturing the exact
  `docker run` arguments with Docker calls mocked.
- **No live GitHub testing, by rule.** F3's GitHub-side preconditions (fork PR runs can upload
  artifacts; the artifact list is repo-wide and newest first) and U1 (scope of the commit
  signature's `verified` flag) were not exercised against GitHub. Both need a private scratch
  repository and are described as such.
- **"Already reported?" not checked.** GitHub search in this session is scoped to the fork, so
  upstream issues and advisories could not be searched. Code is confirmed unfixed upstream.
- **github.com page fetches return 403** through this environment's proxy, so the `//` URL
  cosmetic issue is unverified.
- **Out of scope / not covered:** the ~1,400 `projects/*` fuzz harnesses (third-party code with
  its own upstream), `infra/build/functions` Cloud Build paths (need GCP), and `infra/experimental`.
