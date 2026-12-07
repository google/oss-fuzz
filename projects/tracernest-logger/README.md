# OSS-Fuzz Integration for TracerNest Logger

This directory contains the [OSS-Fuzz](https://github.com/google/oss-fuzz) project definition and build harness for `tracernest-logger` using [Jazzer.js](https://github.com/CodeIntelligenceTesting/jazzer.js) (`language: javascript`, `libfuzzer`).

## Included Fuzz Targets (`fuzz/`)

| Target | Modules Under Test | Security Invariants Verified |
| :--- | :--- | :--- |
| `fuzz/fuzz_safe_regex.js` | `SafeRegex` (`src/security/safe-regex.ts`), `HttpLogger.matchGlobLinear` (`src/middleware/http-logger.ts`) | ReDoS (`CWE-1333`) & regex injection (`CWE-185`) bounds, Thompson NFA compilation caps (`MAX_NFA_STATES = 1024`), bounded linear evaluation time. |
| `fuzz/fuzz_sanitizer_and_svg.js` | `Sanitizer` (`src/security/sanitizer.ts`), `sanitizeSvg` (`src/ui/dashboard-html.ts`) | ANSI/HTML entity escaping, secret/PII redaction stability, SVG XSS blocking (`<script>`, `<foreignObject>`, entity-encoded URIs). |
| `fuzz/fuzz_trace_and_ip.js` | `TraceContextManager` (`src/core/trace-context.ts`), `client-ip` (`src/security/client-ip.ts`) | W3C `traceparent`/`tracestate`/`baggage` control-character & length enforcement, all-zero rejection, proxy CIDR IP extraction. |
| `fuzz/fuzz_crypto_and_http_sanitize.js` | `CryptoSecurity` (`src/security/crypto.ts`), `FastCrypto` (`src/security/fast-crypto.ts`), `HttpLogger.sanitizeUrl` / `sanitizeObject` | Timing-safe comparisons, malformed JWT/AEAD payload error safety, URL token redaction, prototype-pollution (`__proto__`/`constructor`) immunity. |

## Running Locally

### Deterministic Seed & Mutation Regression Suite (Zero Dependencies)

```bash
npm run build
node --test dist/tests/fuzz.test.js
```

### Continuous Coverage-Guided Fuzzing with Jazzer.js

Install `@jazzer.js/core` ephemerally (`--no-save` preserves zero runtime/lockfile changes) and run any target:

```bash
npm install --no-save @jazzer.js/core
npx jazzer fuzz/fuzz_safe_regex.js fuzz/corpus/fuzz_safe_regex --sync -- -max_total_time=30
```

## Upstream `google/oss-fuzz` Onboarding

To enable continuous OSS-Fuzz infrastructure fuzzing on Google's cluster (and trigger upstream OSS-Fuzz recognition in OpenSSF Scorecard):

1. Fork [`google/oss-fuzz`](https://github.com/google/oss-fuzz).
2. Copy the three files from `oss-fuzz/` (`project.yaml`, `Dockerfile`, `build.sh`) into `projects/tracernest-logger/` in your fork.
3. Verify locally with OSS-Fuzz helper scripts:
   ```bash
   python3 infra/helper.py build_image tracernest-logger
   python3 infra/helper.py build_fuzzers tracernest-logger
   python3 infra/helper.py check_build tracernest-logger
   ```
4. Open a pull request to `google/oss-fuzz` adding `projects/tracernest-logger/`.
