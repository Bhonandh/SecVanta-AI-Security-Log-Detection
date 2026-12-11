# SecVanta Repository Audit

## Summary

Initial read-only audit of the repository at `e191bdd` (`Phase2f`). Since then,
12 of the 15 findings have been fully fixed in user-requested batches. Batch 3
added opt-in retention and bounded dependencies; remaining scope is recorded
below. No commit was made.

| Severity | Open findings |
|---|---:|
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 1 |
| LOW | 2 |
| INFO | 0 |

### Remaining risks

1. Retention now removes the requested event, alert, batch, and ML history, but
   raw rows in `logs` remain unbounded (AUD-06); decide whether they should
   also expire.
2. Python dependency ranges now have upper bounds and frontend runtime
   versions are exact, but Docker base-image tags remain floating (AUD-12).
3. Historical author metadata remains unchanged; 143 Ruff findings are
   deferred as style or non-behavioral issues (AUD-13).

## Findings

`SUSPECTED` means the source behavior is established, but the stated
exploitation/deployment condition was not verified in a real browser or
production environment.

| ID | Severity | Area | Evidence | Reproduction | Impact | Proposed fix | Effort |
|---|---|---|---|---|---|---|---|
| AUD-01 (FIXED: `test_tailer_accepts_legacy_live_directory_and_prefers_secventa_name`, `test_live_service_uses_live_directory_alias_precedence`, `test_simulator_uses_legacy_live_directory_when_current_name_is_unset`) | HIGH | Config compatibility | `config.py:13-18`; `live/tailer.py:74-80`; `live/service.py:97-102`; `tools/simulate_logs.py:179-182` | Set only `SENTINEL_LIVE_LOG_DIR=/tmp/logs`, unset `SECVANTA_LIVE_LOG_DIR`, then construct `LogTailer([], root=None)`. It raises `ValueError: SECVANTA_LIVE_LOG_DIR is not configured`. | Breaks live monitoring for an explicitly supported legacy environment name; Phase 2 item F requires old names to remain honored. | Use `config.get_env("LIVE_LOG_DIR")` consistently in the tailer, service, and simulator. | S |
| AUD-02 (FIXED: `test_global_request_limit_covers_generic_ingest`, `test_request_body_limit_counts_streamed_chunks_without_content_length`, `test_validation_responses_omit_raw_input_values`) | MEDIUM | Request limits / error output | `app.py:71-131`, `617-626`; `tests/test_batch2_hardening.py` | Previously, POSTing a 6 MiB unknown field to `/api/ingest` returned 422 and echoed the body. Regression tests now assert a 413 on `/api/ingest`, a streamed-body cap, and that 422 details omit raw `input` values. | Authenticated clients could previously make the app buffer and reflect oversized JSON requests; request/body memory amplification was possible. | Fixed with a configurable global 6 MiB request cap and recursive omission of `input` fields from validation details. | S |
| AUD-03 (FIXED: `test_auth_ip_lockout_covers_rotating_usernames`, `test_auth_failure_entries_expire_and_map_stays_capped`) | MEDIUM | Authentication / resource limits | `app.py:67`, `134-192`; `tests/test_batch2_hardening.py` | Send failed Basic-auth requests to a protected route using many unique usernames from one source IP. The regression test now verifies the IP-only bucket locks out at 10 failures, stale entries expire, and the map remains capped. | An unauthenticated client could previously bypass the per-username 10-failure lockout by rotating names and grow process memory with retained keys. | Fixed with per-IP and per-(IP, username) 10-failure/60-second buckets, stale-entry pruning, and a 4,096-key cap. | M |
| AUD-04 (FIXED: `test_manual_analysis_and_intel_share_limiter_and_retry_after`) | MEDIUM | Provider abuse / rate limits | `app.py:212-239`, `1021-1031`, `1105-1115`, `1193-1203`; `tests/test_batch2_hardening.py` | With valid credentials, call the alert analysis, incident analysis, and public-IP intelligence routes. The regression test verifies the shared per-client limit and `Retry-After` across routes. | Manual calls previously bypassed the automatic-triage limit and could trigger repeated paid LLM requests or threat-intelligence quota use. | Fixed with a configurable shared per-client 10/minute limiter. Existing GET/POST methods were preserved. | M |
| AUD-05 (FIXED: `test_provider_response_size_or_truncation_uses_rule_fallback`, `test_response_read_cap_is_configurable_and_bounded`, `test_intel_rejects_oversized_response`) | MEDIUM | Outbound response handling | `http_response.py:1-37`; `ai_engine/providers.py:216,248`; `intelligence/intel.py:23`; `tests/test_batch2_hardening.py` | Mock provider and intel responses with an oversized `Content-Length` or a body shorter than its declaration. Tests verify provider failures use the rule-based fallback and intel results become unavailable. | A large or malformed upstream response could previously consume unbounded process memory. | Fixed with a shared configurable 1 MiB bounded reader that rejects oversized declarations and truncated reads. | M |
| AUD-06 (PARTIAL: `test_retention_is_off_by_default_and_deletes_nothing`, `test_retention_removes_only_expired_data_and_preserves_active_state`, `test_retention_deletes_in_bounded_chunks`, `test_lifespan_runs_retention_at_startup_and_stops_task`, `test_live_status_exposes_retention_and_database_metrics`, `test_storage_size_includes_sqlite_wal_file`, `shows read-only database size, row counts, and retention status`) | MEDIUM | Persistence / retention | `database/store.py:1492-1660`; `app.py:562-614`; `live/service.py:151-160`; `frontend/src/live/LiveSettings.jsx:90-106`; `tests/test_retention.py:35-190` | Set `SECVANTA_RETENTION_DAYS=30`, start the app, and inspect `/api/live/status` and Live Settings; fixture tests verify only eligible rows are deleted and active state survives. | Requested categories are cleaned in bounded transactions, but raw `logs` rows are not deleted and can still grow the SQLite database. | Retention and status UI are implemented. Decision needed whether raw logs should also expire; no deletion was added beyond the explicitly listed categories. | M |
| AUD-07 (FIXED: `test_oversized_line_is_quarantined_without_stopping_other_sources`, `test_live_offsets_migrate_discard_state_additively`) | MEDIUM | Tailer reliability | `live/tailer.py:140-166`; `live/service.py:80-93`; `tests/test_live_tailer.py::test_oversized_unterminated_line_is_not_silently_discarded` | Put a line exceeding `MAX_READ_BYTES` (256 KiB) without a newline in a configured file and start monitoring. `_read_batch` raises; `_run` records the error, persists `running=False`, and exits. | A single oversized or incomplete source line halts all monitoring for that worker until an operator restarts it. The existing test checks the exception and checkpoint, not the manager's stop/recovery behavior. | Quarantine/skip or incrementally consume oversized lines with a visible error; keep the worker alive for other files and define a recovery policy. | M |
| AUD-08 (FIXED: `test_compose_forwards_ai_provider_and_model_defaults`) | MEDIUM | Container configuration | `docker-compose.yml:7-22`; `ai_engine/providers.py:13-15`, `229-232`, `258-262`; `README.md:149-156` | Set `SECVANTA_AI_PROVIDER=groq` and `GROQ_MODEL=...` in the Compose environment and inspect `docker compose config`; neither value is passed to the container. `select_provider()` therefore uses its Gemini default. | The documented Groq provider/model choice does not work through Compose even though `GROQ_API_KEY` is passed. | Pass `SECVANTA_AI_PROVIDER` and `GROQ_MODEL` through Compose with documented defaults. | S |
| AUD-09 (FIXED: `test_origin_check_matches_scheme_host_and_effective_port`, `test_forwarded_proto_requires_trusted_proxy_setting`) | LOW | CSRF / origin validation | `app.py:594-657`; `tests/test_batch2_hardening.py` | Send a state-changing request with a same-host but different-scheme or different-port `Origin`; tests verify rejection. A matching effective origin succeeds. `X-Forwarded-Proto` changes the comparison only when `SECVANTA_TRUSTED_PROXY=true`. | The prior fallback compared only the origin authority to `Host`, omitting scheme/effective-port checks. | Fixed with normalized scheme/host/effective-port comparison and opt-in trusted forwarded-proto handling, documented in README. | S |
| AUD-10 (FIXED: `backs off after poll errors and resets the delay after success`) | LOW | Live UI polling | `frontend/src/LiveMonitoring.jsx:127-163` | Make one or more live requests fail continuously and observe the next poll. The `finally` block always schedules another poll after 2,000 ms. | The shared loop does not pile up requests, but an outage continues to generate a fixed rate of requests instead of backing off. | Apply bounded exponential backoff with reset after a successful poll. | S |
| AUD-11 (FIXED: `test_smoke_simulator_uses_a_distinct_source_ip_per_run`; three consecutive `tools/live_smoke.py` runs passed) | LOW | Smoke-test repeatability | `tools/live_smoke.py:87-156`; `tools/simulate_logs.py:32-44` | Run `tools/live_smoke.py` three times against the same persistent database. Run 1 passed; runs 2 and 3 timed out waiting for a new `brute_force` feed item. Each run has a unique filename, but the simulator reuses `192.0.2.100`; existing alert deduplication/cooldown and the feed cursor can leave no new alert ID to observe. | Repeated smoke-test failures are false negatives for this scenario, not evidence that the first successful live pipeline stopped working. | Isolate each smoke run's database/session or use a unique source indicator and assert against both new and existing correlated alerts. | S |
| AUD-12 (PARTIAL: bounded Python requirements and exact frontend runtime versions) | LOW | Reproducibility / dependencies | `requirements.txt:1-5`; `requirements-ml.txt:1-2`; `requirements-dev.txt:1-4`; `frontend/package.json:10-17`; `frontend/package-lock.json:7-20`; `Dockerfile:1-8` | Rebuild after upstream releases. Python requirements now have compatible upper bounds and `npm ci` uses exact runtime versions; Docker still uses floating `node:22-slim`/`python:3.12-slim` tags. | Python and frontend resolution is bounded/repeatable, but base-image contents can still change. No base image was changed as requested. | Consider pinning base-image digests in a separate approved change. | M |
| AUD-13 (DEFERRED: Ruff style findings; historical author metadata unchanged) | LOW | Repository hygiene / lint | Git metadata: 9 reachable commits contain `Co-authored-by: Copilot` trailers (`f4f150b`, `09756cc`, `5dece00`, `9883157`, `4d54c93`, `edaf7ae`, `c32e7b0`, `cc3d59e`, `6ea6b21`). `git log --all` reports 38 commits as `BHONANDH KANDRU` and 2 as `BHONANDH SAI`. `ruff check .` reports 143 diagnostics; see the rule-count table below. | Inspect the cited Git metadata and run `ruff check .`. | Existing history was not rewritten. Ruff reports no undefined names or behavior-changing builtin shadowing; the two unused locals were reviewed and do not alter behavior. | Preserve history. Defer non-behavioral lint cleanup; no `ruff format` or automatic fixes were run. | S |
| AUD-14 (FIXED: `test_live_paths_reject_control_characters`, `test_live_directory_rejects_control_characters`, `test_tailer_error_escapes_control_characters_in_display_path`) | LOW | Log forging | `live/tailer.py:19-43`, `155-170`, `215-236`; `tests/test_batch2_hardening.py` | Configure a watched file or live directory containing CR, LF, tab, or DEL; tests verify validation fails. A direct oversized-line error test verifies the displayed path uses escaped representation. | A user able to configure watched paths and influence files in the live directory could previously forge apparent log records in application stdout. | Fixed by rejecting Unicode control characters in the live root and file paths, and escaping display-path values in errors. | S |
| AUD-15 (FIXED: `test_large_pagination_cursors_return_422`) | LOW | Query validation / error handling | `app.py:596-600` (offset has only `ge=0`); `app.py:638-644` (feed cursor has only `ge=0`); `database/store.py:880`, `1115` | As an authenticated caller, request `/api/analysis?offset=9223372036854775808` or `/api/live/feed?since=9223372036854775808`. Direct calls to the corresponding store methods reproduced `OverflowError: Python int too large to convert to SQLite INTEGER`. | An authenticated client can provoke a 500 on paging endpoints with an integer outside SQLite's signed 64-bit range. No stack trace was returned by the API error handler, but the request is not rejected as a validation error. | Add an upper bound no greater than SQLite's signed 64-bit integer maximum for cursor/offset parameters. | S |

## Tool results

| Tool / command | Result | Could not run / interpretation |
|---|---|---|
| `pytest -q -W error` | Starlette/httpx warning is gone after declaring `httpx2`; 12 tests fail and 446 pass because of unclosed-resource warnings (details below). | Existing SQLite/file/upload test-path `ResourceWarning`s are escalated by pytest; they were not chased in this batch. |
| `pytest -q` in the clean ML environment | 458 passed. No warning summary. | — |
| `pytest -q` in the clean environment without scikit-learn | 452 passed, 6 skipped. | Six sklearn-specific tests skip; the pure-Python fallback path is exercised. |
| `ruff check .` | 143 diagnostics across 17 rule codes. | No real undefined-name or behavior-changing builtin-shadowing issue was found. All remaining diagnostics are listed as DEFERRED (style/non-behavioral) below. |
| `ruff format --check .` | Failed: 44 files would be reformatted; 14 were already formatted. | No formatting changes run. Flake8 was not run because Ruff was available. |
| `bandit -r . -x tests` | 1,112 issue records, including 1,043 B101 assert findings under tests; `-x tests` did not exclude all test paths. | Re-run with explicit test globs produced 31 production-path records and no confirmed vulnerability. B310 mostly flags fixed HTTPS provider URLs; B104 flags intentional bind-all defaults; B608 flags reviewed internal SQL construction with parameterized values/controlled identifiers; B311 flags seeded simulator randomness; B105 flags the explicit development-only `admin` value; B404/B603 flag a non-shell simulator subprocess. These are scanner false positives or intentional patterns, not accepted as findings. |
| `pip-audit -r requirements.txt` | No known vulnerabilities found. | — |
| `pip-audit -r requirements-ml.txt -r requirements-dev.txt` (supplemental) | No known vulnerabilities found. | — |
| `mypy app.py ai_engine/anomaly.py live/anomaly.py incidents/service.py database/store.py` | 12 errors in 3 files. | Per request, errors were reported but not chased: missing variable annotations (`store.py:19`, `app.py:54,57`); missing sklearn implementation in the no-sklearn venv (`anomaly.py:194`); missing ReportLab stubs (`app.py:31-33`); and app.py type mismatches at lines 211-213, 222, and 1127. |
| `cd frontend && npm ci && npm test -- --run` | 14 test files passed; 51 tests passed after a clean install. | Vitest/jsdom only; it is not a real-browser console run. |
| `npm run build` | Production build succeeded from the clean install. | No browser runtime was launched. |
| `npm audit --omit=dev` | 0 vulnerabilities. | Dev dependencies are excluded as requested. |
| ESLint | Not configured: no ESLint script/config was found. | Not run. |
| `docker compose config --quiet` | Succeeded. | — |
| `docker build` | Succeeded as `secvanta-audit:local`. | — |
| hadolint | Not installed. | Could not run. |
| `tools/evaluate_demo.py` (3 runs) | Identical on all three runs: see Claims table. Normal had 0 false ML alerts. | Synthetic evaluation only; it is not an accuracy claim. |
| `tools/live_smoke.py` (3 runs) | First passed; second and third timed out waiting for a new brute-force feed alert. | Persistent alert state/deduplication makes this tool non-repeatable as implemented; see AUD-11. |

### Batch 3 verification details

The clean ML environment installed `requirements-dev.txt` and
`requirements-ml.txt`; the clean no-sklearn environment installed only
`requirements-dev.txt`. Both reported `pip check` with no broken requirements.
`npm ci` installed from the synchronized lockfile. `httpx2>=2.18.1,<3.0` was
added alongside the existing `httpx` dependency because tests import `httpx`
directly; the Starlette deprecation warning no longer appears in the clean
test-client run.

With `-W error`, pytest still escalates pre-existing resource warnings into
failures: unclosed SQLite connections collected from store query paths
(`database/store.py:506`); unclosed buffered files in live-tailer tests
(`tests/test_live_tailer.py:165,199`); and unclosed multipart
`SpooledTemporaryFile` objects in upload tests
(`tests/test_analysis_batches.py`, `tests/test_apache_ingestion.py`, and
`tests/test_ssh_ingestion.py`); the structured SQL Server detection test also
fails on an unclosed database warning. Pytest reports these as
`PytestUnraisableExceptionWarning`. The normal clean full suite passes; these
unrelated existing warning paths were not modified.

`ruff check .` reported the following 143 diagnostics. No `ruff format` or
automatic fix was run; all remaining findings are DEFERRED (style or
non-behavioral):

| Rule | Count | Status |
|---|---:|---|
| UP017 | 63 | DEFERRED (style) |
| I001 | 31 | DEFERRED (style) |
| F401 | 7 | DEFERRED (style) |
| SIM117 | 6 | DEFERRED (style) |
| PLW1510 | 6 | DEFERRED (style) |
| TRY004 | 6 | DEFERRED (style) |
| FLY002 | 6 | DEFERRED (style) |
| SIM102 | 3 | DEFERRED (style) |
| FURB162 | 3 | DEFERRED (style) |
| BLE001 | 2 | DEFERRED (style) |
| PLR0402 | 2 | DEFERRED (style) |
| UP041 | 2 | DEFERRED (style) |
| F841 | 2 | DEFERRED (style; inspected unused locals do not change behavior) |
| UP035 | 1 | DEFERRED (style) |
| B008 | 1 | DEFERRED (style) |
| ISC004 | 1 | DEFERRED (style) |
| SIM118 | 1 | DEFERRED (style) |

Bandit's full-tree output should not be read as 1,112 exploitable defects. The
test asserts account for most findings. In production paths the notable classes
were reviewed against the implementation; no SQL injection, unsafe shell
execution, or attacker-controlled URL was confirmed by those flags. The
provider/intel `urlopen` responses now use the shared bounded reader in
`http_response.py` (AUD-05 is fixed).

## Route authentication inventory

The `api` router is created with `dependencies=[Depends(require_auth)]` at
`app.py:522-523`; every route below inherits HTTP Basic authentication. The
seed endpoint additionally requires demo mode. `/docs` and `/openapi.json`
have explicit auth dependencies. The root, `/assets/*`, and `/api/health` are
public.

| Route | Authentication |
|---|---|
| `GET /api/stats` | Required |
| `GET /api/dashboard/records` | Required |
| `GET /api/dashboard/event-counts` | Required |
| `GET /api/analysis` | Required |
| `PUT /api/live/config` | Required |
| `POST /api/live/start` | Required |
| `POST /api/live/stop` | Required |
| `GET /api/live/status` | Required |
| `GET /api/live/feed` | Required |
| `GET /api/live/incidents` | Required |
| `GET /api/live/entities` | Required |
| `GET /api/live/series` | Required |
| `GET /api/live/ml/status` | Required |
| `GET /api/live/anomalies` | Required |
| `GET /api/live/ai/status` | Required |
| `POST /api/live/ml/seed-baseline` | Required + `SECVANTA_DEMO_MODE` gate; returns 403 otherwise |
| `POST /api/analysis` | Required |
| `GET /api/analysis/{batch_id}` | Required |
| `PATCH /api/analysis/{batch_id}` | Required |
| `DELETE /api/analysis/{batch_id}` | Required |
| `GET /api/analysis/{batch_id}/export/{report_format}` | Required |
| `GET /api/logs` | Required |
| `GET /api/alerts` | Required |
| `POST /api/alerts/{alert_id}/resolve` | Required |
| `POST /api/alerts/bulk-resolve` | Required |
| `GET /api/alerts/{alert_id}/analyze` | Required |
| `POST /api/ingest` | Required |
| `POST /api/ingest/ssh` | Required |
| `POST /api/ingest/apache` | Required |
| `POST /api/simulate` | Required |
| `GET /api/intel/all` | Required |
| `GET /api/intel/{ip}` | Required |
| `GET /api/incidents` | Required |
| `POST /api/demo/ingest` | Required |
| `GET /api/incidents/{incident_id}` | Required |
| `PATCH /api/incidents/{incident_id}` | Required (also explicit route dependency) |
| `POST /api/incidents/{incident_id}/notes` | Required (also explicit route dependency) |
| `POST /api/incidents/{incident_id}/analyze` | Required |
| `GET /api/reports/{report_format}` | Required |
| `GET /docs` | Required |
| `GET /openapi.json` | Required |
| `GET /api/health` | Public |
| `GET /` | Public |
| `/assets/*` | Public static bundle |

Auth uses HTTP Basic, not cookies or server sessions. Therefore `HttpOnly`,
`Secure`, and `SameSite` cookie flags and session rotation/invalidation do not
apply. The frontend sign-out clears its in-memory credential state; the server
does not revoke the password or an already-known credential. Password checks
use `secrets.compare_digest`; ten failures per `(client IP, username)` or per
client IP trigger a 60-second lockout. Stale entries are pruned and the
lockout map is capped at 4,096 keys (AUD-03 fixed). An unset or too-short
password produces 503, except exact `admin` in explicit development mode. No
production default password was found.

## Security review

### Input, paths, output, and request boundaries

- A global streamed request-body cap defaults to 6 MiB and covers every route;
  individual upload/paste handlers retain their stricter 5 MiB content limit.
  Filenames are reduced to a basename and rejected on invalid upload conditions
  (`app.py:71-131`, `205-234`).
- `LogIngest.raw_log` is limited to 20,000 characters, and most query
  parameters use `Literal`, `Query` bounds, or explicit allowlists. Feed and
  history reads are capped; `minutes` accepts only 5/15/60 for entities and
  60 for series. Cursor/offset integers lack an upper bound and can overflow
  SQLite at 2^63 (AUD-15). The global body cap and 422 `input` redaction are
  covered by the AUD-02 regression tests.
- The live path check rejects absolute paths, `..`, empty components,
  backslashes and NULs, resolves the root, checks common-path containment,
  rejects symlinks and control characters, and opens relative to directory
  file descriptors with `O_NOFOLLOW` (`live/tailer.py:19-79`). Tests cover
  traversal, symlink escape/swap, and control characters. No path escape or log
  forging was reproduced.
- No `dangerouslySetInnerHTML` use was found. React renders the HTML-looking
  username as text; `LiveFeed.test.jsx` explicitly tests
  `<img src=x onerror=alert(1)>`.
- CSV exports prefix formula-leading values; JSON uses `json.dumps`; PDF
  paragraphs/evidence are escaped before ReportLab rendering
  (`app.py:1104-1150` and analysis export implementation). A PDF text probe did
  not produce a JavaScript URI or `/URI` annotation. No CSV formula execution
  or active PDF injection was reproduced.
- Log fields are preserved as evidence, not interpolated into shell commands.
  Reviewed exception paths record exception type/context or expose a bounded
  status error; path values in tailer errors use escaped representations. No
  stack trace is returned by the API error handlers.
- Reviewed detection and parser regexes use fixed expressions and bounded
  spans where variable-length matching is used; no catastrophic-backtracking
  pattern was confirmed. No dedicated adversarial ReDoS fuzzing was run.
- SQL in `database/store.py` uses bound parameters for values. Dynamic query
  fragments flagged by Bandit are internal/allowlisted identifiers, not
  request-derived SQL values; no injectable route parameter was confirmed.
- State-changing API responses set CSP, `X-Content-Type-Options`,
  `X-Frame-Options`, and `Referrer-Policy` in `app.py:631-657`. CORS
  middleware is not configured; mutation origin validation compares scheme,
  host, and effective port. Trusted proxy proto handling is opt-in via
  `SECVANTA_TRUSTED_PROXY` (AUD-09 fixed).

### SSRF, secrets, and external services

- Gemini, Groq, VirusTotal and AbuseIPDB use fixed HTTPS hostnames, standard
  certificate verification, and an 8-second socket timeout. API keys are
  sent in headers, not query strings. Provider errors log provider and
  exception type; no key was found returned by an API or included in frontend
  source/bundle.
- Provider/intel response reads are capped at 1 MiB by default and reject
  oversized `Content-Length` or truncation (`http_response.py`). The timeout
  remains a socket timeout, not a total-request deadline.
- `.env` is ignored by Git (`.gitignore:10`) and Docker (`.dockerignore:11`).
  A local `.env` exists but was not read. A search of reachable Git history
  patches for common Gemini/Groq/AWS/private-key formats found no matching
  secret. This is a pattern scan, not proof that arbitrary secrets never
  existed.
- Threat-intel requests avoid private/reserved IPs locally; tests cover that
  behavior (`tests/test_platform_baseline.py::test_intelligence_does_not_send_private_or_reserved_ips_to_providers`).
  Public-IP intel lookups share a per-client 10/minute manual limiter with
  alert and incident analysis (AUD-04 fixed).

### LLM safety

- Both providers use the same `_prompt` and validation implementation in
  `ai_engine/providers.py`; the legacy per-alert adapter routes through the
  unified analysis implementation. The payload is framed as untrusted JSON
  inside a random nonce delimiter. Unicode Cc/Cf controls are stripped;
  instruction-matching evidence lines are replaced with a withheld marker.
- Per incident, the prompt includes at most 20 alerts, 5 evidence entries per
  alert, 800 characters per raw line, and 24,000 serialized untrusted-data
  characters. Output schema and field lengths are validated; URL/markdown
  artifacts are removed; suggested MITRE stays separate from confirmed
  mappings; output contains no AI-controlled risk score.
- The legacy per-alert endpoint has the same protections. Tests:
  `tests/test_prompt_injection.py::test_provider_withholding_nonce_output_and_risk_invariance`
  and `::test_legacy_endpoint_preserves_risk_and_confirmed_mitre`.
- Automatic triage uses a 2-second debounce, at most 6 analyses/minute,
  queue/cache caps of 1,000, and an 8-second socket timeout; it runs outside
  the ingestion lock. Tests include
  `tests/test_auto_triage.py::test_provider_does_not_hold_ingestion_lock_or_block_live_ingestion`
  and debounce/rate/cache/fallback cases. Manual alert/incident analysis and
  public-IP intel lookups use a separate shared 10/minute client limiter
  (AUD-04 fixed).
- Without a configured key or on provider failure, the deterministic response
  is labelled “Rule-based fallback”. The opt-in `tools/try_provider.py` exists;
  it was not run because no live provider call was needed for this audit.

### Container, deployment, and dependencies

- The Docker runtime uses `USER 10001:10001`, exposes port 8000, creates
  data/log directories owned by that UID, uses named Compose volumes, and has
  a healthcheck (`Dockerfile`, `docker-compose.yml`). Docker's command sets
  `--workers 1`; the app warns when more than one worker is configured but
  does not prevent an operator from overriding it.
- Compose defaults to binding `0.0.0.0:8000`; `SECVANTA_BIND_ADDRESS` can
  restrict the host binding. This is documented deployment behavior, not an
  authentication bypass. The base image tags and Python package ranges are
  not digest/version pinned (AUD-12).
- Pip and npm audits found no known vulnerabilities in the requested runtime
  sets, including the optional ML requirement. Findings about currently
  unpinned versions are reproducibility concerns, not known CVEs.
- The CI workflow installs backend dev dependencies, runs frontend install,
  build and tests, then `pytest -q` (`.github/workflows/ci.yml`). It does not
  run Ruff, Bandit, mypy, pip-audit, npm audit, or a separately asserted
  no-sklearn job. Because `requirements-dev.txt` does not install
  `requirements-ml.txt`, the CI test environment normally exercises the
  fallback path.

## Correctness and reliability

- Tailer tests cover partial-line resume, rename/create rotation, truncation,
  inode resume, missing rotated files/possible-gap reporting, symlink safety,
  and draining open renamed/unlinked files. Batch reads are bounded to 100
  lines and 256 KiB. Oversized incomplete lines stop the worker (AUD-07).
- The live worker is restored in lifespan, stopped/joined on shutdown, and
  reports worker exceptions. ML scoring is drained after the shared ingest
  lock; tests assert no model/provider work blocks ingestion.
- Event-time buckets close only behind the watermark; events more than five
  minutes ahead do not advance it. The future-event counter, late events,
  warm-up, restart persistence, poisoning guard, fixed seeds, bounded tracked
  entities/history, optional sklearn fallback, and ML severity/MITRE
  invariants have focused tests. `tests/test_anomaly.py`,
  `tests/test_live_anomaly.py`, and `tests/test_live_api.py` cover these.
- Timezone-naive syslog parsing uses configured timezone/default UTC and
  year-rollover behavior is tested (`tests/test_ssh_ingestion.py::test_syslog_year_rollover_and_configured_timezone`).
  DST folds/gaps were not independently fuzzed.
- SQLite uses WAL and a 15-second busy timeout (`database/store.py:314-327`).
  Migrations add columns/indexes behind existence checks (`store.py:200-257`);
  no destructive migration was found. Live query indexes exist. There is no
  retention policy (AUD-06); crash-injection testing was not performed.
- Rule detection has 21 `detect_*` functions called by `run_all`
  (`detections/engine.py:116-707`). SQLi narrowing and positive/negative
  cases are tested; `KNOWN_BAD_IPS` is in `config.py` and the set contains no
  documentation-range indicators. Config readers/tests support old
  `SENTINEL_*` names except the live-log direct reads in AUD-01.
- No TODO/FIXME/XXX markers or confirmed unhandled bare `except:` clauses
  were found. Broad exception handlers in the worker/detection paths log or
  surface the failure; cleanup handlers re-raise after cleanup.

## Frontend review

- One recursive poll loop shares the Live data requests, waits for each batch
  before scheduling the next, is capped at 200 feed/anomaly items, and clears
  its timer when Live unmounts. It lacks error backoff (AUD-10).
- Live state, feed rows, observations, and anomaly lists are bounded. Values
  derived from logs render as text. Accessible nav uses `aria-current`, CSS
  provides visible focus, severity uses an icon plus label, and
  `prefers-reduced-motion` is honored. Measured severity text contrast is at
  least 6.45:1 against the card background, above the 4.5:1 target. No
  automated contrast-ratio test was found.
- Manual-mode behavior is substantially preserved: manual-specific components
  remain, `FeedCards` uses the original severity presentation unless the
  explicit `live` prop is supplied, and the 48 frontend tests pass. However,
  shared `App.jsx` routing/error handling and `FeedCards.jsx` changed since
  `phase1-done`; there was no side-by-side browser comparison, so exact visual
  equivalence is only PARTIAL.
- The package manifests/lockfile are unchanged from `phase1-done`; no new
  runtime dependency was added. Gzipped JS/CSS grew approximately 20.6 kB
  combined (JS 78,633 to 93,469 bytes; CSS approximately 5.11 to 10.84 kB),
  below the +30 kB target.
- Browser console/React warnings and the required screenshots could not be
  independently checked: no browser binary was available. Vitest tests use
  jsdom; the production build succeeded.

## Spec conformance

Statuses are `DONE`, `PARTIAL`, `MISSING`, or `DIFFERENT`. “No dedicated test”
marks a requirement whose implementation was inspected but whose exact
behavior is not independently asserted.

### `docs/PHASE1.md`

| Requirement | Status | Evidence / test coverage |
|---|---|---|
| Reuse parse/ingest/detect/correlate pipeline and shared lock; preserve validation, dedup, fingerprints and cooldowns | DONE | `app.py:294-417`; `tests/test_analysis_batches.py::test_manual_and_live_style_batches_serialize_and_correlate` |
| Tail SSH/Apache/auto files beneath configured root; reject traversal/symlinks | DONE | `live/tailer.py:17-69`; `tests/test_live_tailer.py::test_rejects_traversal`, `::test_rejects_symlink_escape_and_symlink_swap` |
| Persist offset/inode, buffer partial lines, bounded batch, one rolling analysis with provenance | DONE | `live/tailer.py:140-190`; `database/store.py:67-107`; `tests/test_live_tailer.py::test_resume_and_partial_lines` |
| Seeded current-time scenarios; normal alert-free; staged rotation demo | DONE | `tools/simulate_logs.py`; `tests/test_live_simulator.py::test_seeded_generation_is_deterministic_for_fixed_time`, `::test_rotation_demo_stages_ingest_markers_and_detect_gap` |
| Auth and origin checks for live configuration/start/stop/status/feed | DONE | `app.py:594-657`; `tests/test_live_api.py::test_all_live_routes_require_auth`; `tests/test_batch2_hardening.py::test_origin_check_matches_scheme_host_and_effective_port` |
| Persist mode, live status/feed/events/counters and evidence provenance | DONE | `database/store.py:67-107`; `tests/test_live_api.py::test_config_lifecycle_status_and_live_only_feed` |
| Docker volumes, setup and reliability docs | DONE | `docker-compose.yml`; README setup and Reliability and rotation sections |
| Suites/build; SSH brute-force creates alert/incident; manual analysis usable during live ingestion | DONE | Backend/frontend suites and build pass; `tools/live_smoke.py` passed once; concurrency test in `tests/test_auto_triage.py` |
| Live routes authenticated; path traversal and symlink escapes rejected | DONE | API auth test and tailer path tests above |
| Drain renamed/unlinked open file; restart resume/missing inode possible gap; truncation/head-hash best-effort detection | DONE | `live/tailer.py:126-240`; `tests/test_live_tailer.py::test_rotation_and_truncation`, `::test_restart_missing_rotated_file_reports_possible_gap`, `::test_renamed_unlinked_file_is_drained_from_open_handle` |
| Documented unavoidable gap cases and durable-forwarder recommendation | DONE | `docs/PHASE1.md:30-34`; README Reliability and rotation section |

### `docs/PHASE2.md` (A–F and C2 prompt-injection)

| Requirement | Status | Evidence / test coverage |
|---|---|---|
| A: per-entity one-minute event-time features, including source-specific counts/ratios | DONE | `ai_engine/anomaly.py`; feature tests in `tests/test_anomaly.py` |
| A: score only closed buckets; protect watermark from events >5 minutes in future | DONE | `ai_engine/anomaly.py:287-328`; `tests/test_anomaly.py::test_future_events_are_retained_without_advancing_watermark`, `::test_five_minute_future_boundary` |
| A: lazy sklearn IsolationForest; pure-Python MAD fallback; optional dependency and active-model reporting | DONE | `ai_engine/anomaly.py`; `requirements-ml.txt`; `tests/test_anomaly.py::test_fallback_is_lazy_and_reports_model`; no-sklearn suite passed |
| A: warm-up progress and no alerts before baseline minimum | DONE | Default minimum 20 buckets in `ai_engine/anomaly.py:176`; `tests/test_anomaly.py::test_warmup_spike_normal_and_explanations` |
| A: exclude rule-alerted buckets from training | DONE | `tests/test_live_anomaly.py::test_later_rule_retracts_closed_baseline`, `::test_late_rule_retracts_paths_from_baseline` |
| A: bounded entities/history, persistence and demo seed | DONE | `ai_engine/anomaly.py`; store schema; restart/eviction/seed tests in `tests/test_anomaly.py` |
| A: explain anomaly score with top features and baseline values | DONE | `ai_engine/anomaly.py`; `tests/test_anomaly.py::test_warmup_spike_normal_and_explanations` |
| A: required unit-test areas | DONE | `tests/test_anomaly.py` covers features, closure, watermark, warmup, spike/normal, fallback, caps, poisoning, determinism and restart |
| B: score after batch outside shared ingestion lock | DONE | `live/tailer.py` and `live/anomaly.py`; `tests/test_live_anomaly.py::test_no_model_work_under_ingestion_lock` |
| B: ML alerts use existing correlation/incident/export path; additive `detection_source` | DONE | `database/store.py:47`, `live/anomaly.py`; live integration tests |
| B: ML has no confirmed MITRE, severity capped MEDIUM; rule overlap gets deterministic bonus | DONE | `incidents/service.py:10-76`; `tests/test_live_anomaly.py::test_ml_alert_invariants_enforced`, `::test_bonus_is_pairwise_and_order_independent` |
| B: cooldown/dedup and feature evidence | DONE | `live/anomaly.py`; cooldown/dedup tests in `tests/test_live_anomaly.py` |
| B: warn on multiple workers | DONE | `app.py:511-518`; Docker command uses one worker |
| C: unified Gemini/Groq provider; legacy per-alert endpoint remains and persists | DONE | `ai_engine/providers.py`, `ai_engine/analyst.py`, `app.py:915-923`; `tests/test_prompt_injection.py::test_legacy_endpoint_preserves_risk_and_confirmed_mitre` |
| C2: untrusted-data framing, control stripping, nonce delimiter, injection-line withholding, schema validation, safe output, no AI risk/confirmed MITRE control | DONE | `ai_engine/providers.py:31-190`; `tests/test_prompt_injection.py::test_provider_withholding_nonce_output_and_risk_invariance` |
| C: automatic queue, debounce, six/minute cap, cache, timeout, non-blocking ingestion | DONE | `ai_engine/triage.py:14-17`; `tests/test_auto_triage.py`; manual routes have a separate shared client limiter (`tests/test_batch2_hardening.py::test_manual_analysis_and_intel_share_limiter_and_retry_after`) |
| C: no-key/provider-failure deterministic fallback labeled “Rule-based fallback” | DONE | `ai_engine/providers.py:12-29`, `264-280`; `tests/test_auto_triage.py::test_timeout_fallback_label_and_recovery` |
| C: provider mocked, injection/rate/cache/debounce tests and opt-in real-provider script | DONE | `tests/test_auto_triage.py`, `tests/test_prompt_injection.py`; `tools/try_provider.py` exists (not run) |
| D: authenticated ML/AI status, anomalies, config switch and demo-only seed endpoint | DONE | `app.py:673-703`; `tests/test_live_phase2_api.py::test_phase2_endpoints_require_auth`, `::test_ml_status_and_demo_seed_gating_persist` |
| D: Overview model/AI/warmup/rule-vs-ML/unmapped data | DONE | `frontend/src/live/Overview.jsx`; `tests/Phase2Views.test.jsx` |
| D: Feed source badges/filter and ML explanation | DONE | `frontend/src/live/LiveFeed.jsx`; `tests/LiveFeed.test.jsx`, `tests/Phase2Views.test.jsx` |
| D: Incident timeline, AI triage, confirmed/suggested MITRE split and risk bonus | DONE | `frontend/src/live/IncidentDetail.jsx`; `tests/IncidentDetail.test.jsx`, `tests/TriageLabels.test.jsx` |
| D: Sources future-event counter and ingestion data | DONE | `frontend/src/live/Sources.jsx`; live API/view tests |
| D: Top Entities anomaly score/drilldown | DONE | `frontend/src/live/TopEntities.jsx`, `AnomalyFeatures.jsx`; `tests/Phase2Views.test.jsx` |
| D: AI & Anomalies controls/status/seed gating; Settings configuration display | DONE | `AiPlaceholder.jsx`, `LiveSettings.jsx`; `tests/Phase2Views.test.jsx` |
| D: honest labels, no fake data, and loading/empty/error states | PARTIAL | Placeholders and state tests exist; no single exhaustive test for every state in every view |
| E: seeded low-and-slow stays below fixed rule thresholds; normal remains alert-free | DONE | `tools/simulate_logs.py`; `tests/test_demo_evaluation.py::test_seeded_normal_is_alert_free_over_two_minutes` and evaluator run |
| E: evaluator reports each scenario, rules vs ML, time and normal false ML count | DONE | `tools/evaluate_demo.py:136-167`; three runs produced identical table |
| E: low-and-slow is rule-silent and ML-positive | DONE | Three evaluator runs show `N/Y` at 61 seconds; evaluator integration test |
| F: narrow SQLi; bare `select ... from` alone not a hit | DONE | `detections/engine.py:415-422`; `tests/test_phase2_cleanup.py` positive/negative cases |
| F: move known-bad IP indicators and remove documentation ranges | DONE | `config.py`; `tests/test_phase2_cleanup.py::test_malware_simulator_uses_configured_indicators` |
| F: rename env vars while honoring old names | PARTIAL | `config.py:13-18` and compatibility tests work for general settings; direct live-log reads fail (AUD-01) |
| F: README accurately distinguishes deterministic/rules, ML and LLM; synthetic limits/no accuracy claims | DONE | `README.md:527-544`; checked against provider, anomaly and risk code |

### `docs/LIVE_UI.md`

| Requirement | Status | Evidence / test coverage |
|---|---|---|
| Manual mode unchanged; no new runtime deps; inline SVG; gzip growth <30 kB | PARTIAL | No package changes; measured ~+20.6 kB gzipped. Manual shared files changed; tests pass but no browser comparison. |
| No fake data; phase-2 empties hidden/clear; log strings plain text; HTML-looking username test | DONE | `AiPlaceholder.jsx`; `LiveFeed.test.jsx` HTML-looking string case |
| One shared poll loop; stops when leaving Live | DONE | `LiveMonitoring.jsx:61-163`; cleanup clears timer |
| Poll requests do not overlap; backoff on errors | PARTIAL | Recursive poll waits for `Promise.all`, so no pile-up; fixed two-second retries lack backoff (AUD-10) |
| Tokens/theme/typography/spacing/radius/motion | DONE | `frontend/src/live/tokens.css`; no dedicated assertion for every token |
| Sidebar, segmented mode switch, live-only nav, badges/status, accessible current item | DONE | `LiveShell.jsx`; `LiveShell.test.jsx` |
| Hash routing, mode/view persistence and storage-failure handling | DONE | `LiveShell.jsx`, `App.jsx`; `LiveShell.test.jsx` |
| Overview KPIs, chart, alerts/severity, tactics, feed preview, entities and controls | DONE | `Overview.jsx`; `LiveViews.test.jsx` |
| Live Feed filters, pause count, expansion/evidence, 200-row cap and incident link | DONE | `LiveFeed.jsx`, `LiveMonitoring.jsx:12-13`; `LiveFeed.test.jsx` |
| Incidents live/all-time scope including persisted session | DONE | `Incidents.jsx`; `tests/test_live_api.py::test_live_incidents_are_scoped_to_the_persistent_live_batch`, `Incidents.test.jsx` |
| Incident detail fields, risk formula, entities, notes, exports, timeline/evidence, ML/AI panels | DONE | `IncidentDetail.jsx`; `IncidentDetail.test.jsx`, `Phase2Views.test.jsx` |
| Sources paths/counters/events and future-event counter | DONE | `Sources.jsx`; live API tests |
| Top Entities windows, IP dialog and local private/reserved handling | DONE | `TopEntities.jsx`, `IpIntelDialog.jsx`, `intelligence/intel.py`; `tests/test_platform_baseline.py::test_intelligence_does_not_send_private_or_reserved_ips_to_providers` |
| AI & Anomalies placeholder; Settings read-only configuration | DONE | `AiPlaceholder.jsx`, `LiveSettings.jsx`; `Phase2Views.test.jsx` |
| Skeleton, designed empty, error/retry states for all views | PARTIAL | Shared loading/error states and focused view tests exist; exhaustive per-view state matrix is not tested |
| Entities/series API validation, auth, aggregation and time anchor | DONE | `app.py:650-671`; `tests/test_live_api.py::test_live_entities_validate_window_and_ignore_far_future_events`, `::test_live_series_returns_minute_buckets_for_lines_and_alerts` |
| Required accessibility behaviors including focus, severity icon+label and reduced motion | PARTIAL | `aria-current`, focus rules, glyph+label and reduced-motion CSS present; static severity contrast measured >=6.45:1; no automated contrast test |
| Required browser screenshots at 1440x900 and 1280x720 | PARTIAL | No browser binary was available; no screenshots captured |

## Claims and observed values

| Claim | Observed value | Evidence |
|---|---|---|
| Rule detector count | 21 `detect_*` functions in `detections/engine.py`, invoked by `run_all`. | `detections/engine.py:116-707` |
| ML corroboration risk bonus | +10, once when a rule and ML alert overlap by entity/time window; final score capped at 100. | `incidents/service.py:10`, `47-76`; `tests/test_live_anomaly.py::test_bonus_is_pairwise_and_order_independent` |
| Default Gemini model | `gemini-2.0-flash`. | `ai_engine/providers.py:13`; `README.md:155` |
| Default Groq model | `llama-3.3-70b-versatile`. | `ai_engine/providers.py:231-232`; `README.md:156` |
| LLM payload caps | 20 alerts; 5 evidence entries per alert; 800 characters per raw line; 24,000 serialized untrusted-data characters. | `ai_engine/providers.py:148-175` |
| Auto-triage timing/limits | 2-second debounce; 6 analyses/minute; queue cap 1,000; cache cap 1,000; 8-second socket timeout. | `ai_engine/triage.py:14-17`; `ai_engine/providers.py:15`; `README.md:224-228` |
| Injection-line handling | Matching evidence is replaced by a withheld marker before provider submission; output is validated/sanitized. | `ai_engine/providers.py:120-190`; `tests/test_prompt_injection.py::test_provider_withholding_nonce_output_and_risk_invariance` |
| `evaluate_demo.py` output, repeated 3 times | `normal N/N, false ML 0`; `ssh_bruteforce Y/N, 0s`; `web_scan Y/Y, 0s`; `sqli_probe Y/N, 0s`; `password_spray Y/N, 0s`; `prompt_injection Y/Y, 0s`; `low_and_slow N/Y, 61s`; `rotation_demo Y/N, 0s`. | Three identical tool runs; `tools/evaluate_demo.py:136-167` |
| README AI description | Matches the code on rules/deterministic risk, ML feature explanations and fallback, optional LLM triage, confirmed-vs-suggested MITRE separation, synthetic evaluation, warm-up, and no accuracy claims. | `README.md:527-544`; `incidents/service.py`; `ai_engine/anomaly.py`; `ai_engine/providers.py` |
| README's upload limit statement | Uploaded log/paste payloads remain capped at 5 MiB, and all request bodies have a global 6 MiB cap. | `README.md:640`; AUD-02 |

## Repository hygiene and unresolved checks

- `git status` was clean before this document was created. No commit was made.
- Nine reachable historical commits contain the trailer noted in AUD-13.
- No tracked `.env`, database, log, `frontend/dist`, or `node_modules` artifact
  was found; `.env` is ignored by both Git and Docker.
- No TODO/FIXME/XXX marker or confirmed dead code was found. Gemini/Groq have
  separate transport adapters but share prompt construction and validation;
  the legacy per-alert path is an adapter rather than a second prompt stack.
- No real API key or external provider call was used. Arbitrary secret
  formats beyond the history scan patterns were not exhaustively assessed.
- No real browser console, React runtime warning, or screenshot check was
  possible without an installed browser. DST boundary fuzzing, crash
  injection, sustained-load testing, and upstream oversized-response testing
  were not performed.
- Hadolint was unavailable; ESLint was not configured; the provider opt-in
  script was intentionally not run.

Tool results: backend 458 passed (no-sklearn 452 passed/6 skipped); frontend 51 passed/build succeeded; pip-audit found no known vulnerabilities; `pytest -q -W error` failed 12 tests on resource warnings.
Finding counts: 0 CRITICAL, 0 HIGH, 1 MEDIUM, 2 LOW, 0 INFO.
Items needing your decision: whether opt-in retention should also delete raw `logs` rows, which are outside the enumerated deletion scope.
Could not verify (1/2): real-browser console behavior/screenshots, live provider responses/keys, and production reverse-proxy scheme behavior.
Could not verify (2/2): DST fuzzing, injected-crash consistency, sustained-load behavior, and arbitrary non-pattern secret formats.
