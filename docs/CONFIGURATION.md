# Configuration

The application loads `.env` at startup without replacing variables already set in the process environment. Restart SecVanta after changing settings. For settings read through the shared configuration helper, `SECVANTA_*` takes precedence over the matching legacy `SENTINEL_*` name, even when the new value is empty. The legacy alias is used only when the corresponding `SECVANTA_*` variable is absent.

Docker Compose explicitly passes a selected set of variables into the container. A variable in `.env` that Compose does not list is not automatically available inside the container. Compose overrides the database and live-log paths with `/app/data/sentinel.db` and `/app/live-logs`.

## Application and access

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SECVANTA_ENV` (`SENTINEL_ENV`) | `production` | Authentication policy. Only explicit local `development` accepts the exact password `admin`; do not use that mode for deployment. |
| `SECVANTA_USERNAME` (`SENTINEL_USERNAME`) | `admin` | HTTP Basic authentication username. |
| `SECVANTA_PASSWORD` (`SENTINEL_PASSWORD`) | Unset | Required for protected routes; production passwords must be at least 12 characters. Without it, protected endpoints return 503. |
| `SECVANTA_HOST` (`SENTINEL_HOST`) | `127.0.0.1` | Listener host when running `python app.py` directly. |
| `SECVANTA_PORT` (`SENTINEL_PORT`) | `8000` | Listener port when running `python app.py` directly. |
| `SECVANTA_BIND_ADDRESS` (`SENTINEL_BIND_ADDRESS`) | `127.0.0.1` in Compose | Host interface to which Compose publishes port 8000. |
| `SECVANTA_DEBUG` (`SENTINEL_DEBUG`) | `false` | Enables the development debug setting when set to `1`, `true`, or `yes`. |
| `SECRET_KEY` | Random per process | Optional application secret; this setting has no `SECVANTA_` or `SENTINEL_` alias. |
| `SECVANTA_DATA_FILE` (`SENTINEL_DATA_FILE`) | `data.json` beside `config.py` | Legacy JSON data-file path. |
| `SECVANTA_SQLITE_FILE` (`SENTINEL_SQLITE_FILE`) | `data/sentinel.db` | SQLite database path. |
| `SECVANTA_LIVE_LOG_DIR` (`SENTINEL_LIVE_LOG_DIR`) | Unset | Existing allowlisted directory for live files; Compose uses `/app/live-logs`. |
| `SECVANTA_ALLOWED_ORIGINS` (`SENTINEL_ALLOWED_ORIGINS`) | Unset | Comma-separated additional trusted origins for mutation requests. Same-origin checks remain enabled. |
| `SECVANTA_TRUSTED_PROXY` (`SENTINEL_TRUSTED_PROXY`) | `false` | Trust `X-Forwarded-Proto` for origin validation. Enable only behind a trusted proxy that overwrites the header. |
| `SECVANTA_LOG_TIMEZONE` (`SENTINEL_LOG_TIMEZONE`) | `UTC` | IANA timezone used for timezone-naive syslog timestamps. |

HTTP Basic credentials are not encrypted by HTTP itself. For exposure beyond localhost, set `SECVANTA_BIND_ADDRESS=0.0.0.0` and use a TLS reverse proxy, restricting direct access to port 8000. The public `/api/health` endpoint does not require credentials. Original records, findings, incidents, and checkpoints can contain sensitive data; restrict access to the database, logs, and exports. Optional AI and intelligence providers receive relevant investigation data when used. Review their data policies before configuring keys. Do not commit `.env` or credentials.

## Request and retention limits

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SECVANTA_RATE_LIMIT` (`SENTINEL_RATE_LIMIT`) | `60` | Ingestion requests allowed per client during the window. |
| `SECVANTA_RATE_WINDOW` (`SENTINEL_RATE_WINDOW`) | `60` seconds | Ingestion rate-limit window. |
| `SECVANTA_MANUAL_ANALYSIS_RATE_LIMIT` (`SENTINEL_MANUAL_ANALYSIS_RATE_LIMIT`) | `10` | Shared per-client limit for manual alert/incident analysis and intelligence lookups. |
| `SECVANTA_MANUAL_ANALYSIS_RATE_WINDOW` (`SENTINEL_MANUAL_ANALYSIS_RATE_WINDOW`) | `60` seconds | Shared manual-analysis limit window. |
| `SECVANTA_MAX_REQUEST_BODY_BYTES` (`SENTINEL_MAX_REQUEST_BODY_BYTES`) | `6 MiB` | Maximum request body size across routes. |
| `SECVANTA_MAX_UPSTREAM_RESPONSE_BYTES` (`SENTINEL_MAX_UPSTREAM_RESPONSE_BYTES`) | `1 MiB` | Maximum response body read from AI and intelligence providers. |
| `SECVANTA_RETENTION_DAYS` (`SENTINEL_RETENTION_DAYS`) | `0` (off) | Opt-in cleanup age for live events, resolved alerts, closed analysis records, and ML history. |

When retention is enabled, cleanup runs at startup and every 24 hours in bounded transactions. It preserves the rolling live record, open incidents, tailer fingerprints, and the newest 20 ML baseline buckets per entity. Raw rows in the `logs` table are not removed by this policy.

## Detection thresholds

All threshold and window settings below support the corresponding `SENTINEL_*` alias. Values are integers; windows are in minutes unless stated otherwise.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SECVANTA_INCIDENT_CORRELATION_WINDOW` | `60` | Incident correlation window in minutes. |
| `SECVANTA_SSH_BRUTE_FORCE_THRESHOLD` / `SECVANTA_SSH_BRUTE_FORCE_WINDOW` | `5` / `2` | Failed-login threshold and window. |
| `SECVANTA_SSH_PASSWORD_SPRAY_THRESHOLD` / `SECVANTA_SSH_PASSWORD_SPRAY_WINDOW` | `5` / `2` | Password-spray threshold and window. |
| `SECVANTA_SSH_INVALID_USER_THRESHOLD` / `SECVANTA_SSH_INVALID_USER_WINDOW` | `3` / `5` | Invalid-user threshold and window. |
| `SECVANTA_SSH_SUCCESS_FAILURE_THRESHOLD` / `SECVANTA_SSH_SUCCESS_FAILURE_WINDOW` | `5` / `10` | Failure threshold and correlation window for successful logins after failures. |
| `SECVANTA_SSH_MULTI_ACCOUNT_THRESHOLD` / `SECVANTA_SSH_MULTI_IP_THRESHOLD` | `3` / `3` | Distinct-account and distinct-IP activity thresholds. |
| `SECVANTA_SSH_MULTI_ACTIVITY_WINDOW` | `10` | Window for multi-account and multi-IP activity. |
| `SECVANTA_TRUSTED_SOURCES` | Empty | Comma-separated IPs/CIDRs excluded from SSH multi-account and multi-IP activity. |
| `SECVANTA_APACHE_SENSITIVE_PATH_THRESHOLD` / `SECVANTA_APACHE_SENSITIVE_PATH_WINDOW` | `3` / `2` | Distinct sensitive paths without prefix relationships (minimum 3) and window; only 401, 403, 404, or redirects to a known login destination count. Standard Apache access logs do not include redirect destinations. |
| `SECVANTA_APACHE_SIGNATURE_WINDOW` | `5` | Window for web attack signature correlation. |
| `SECVANTA_APACHE_SUSPICIOUS_METHOD_THRESHOLD` | `1` | Suspicious-method threshold. |
| `SECVANTA_APACHE_404_THRESHOLD` | `10` | 404 response threshold. |
| `SECVANTA_APACHE_REQUEST_THRESHOLD` / `SECVANTA_APACHE_ERROR_THRESHOLD` | `300` / `20` | Request-burst and server-error thresholds per source IP per activity window (one minute by default). |
| `SECVANTA_APACHE_ACTIVITY_WINDOW` | `1` | Request and error activity window. |
| `SECVANTA_STRUCTURED_DETECTION_WINDOW` | `5` | Window for structured event correlation. |
| `SECVANTA_DNS_QUERY_THRESHOLD` | `25` | Distinct DNS query threshold. |
| `SECVANTA_DNS_TXT_QUERY_THRESHOLD` | `10` | Distinct TXT-query threshold. |
| `SECVANTA_DNS_NXDOMAIN_THRESHOLD` | `10` | NXDOMAIN threshold. |
| `SECVANTA_DATABASE_FAILED_LOGIN_THRESHOLD` | `5` | Database failed-login threshold. |
| `SECVANTA_DATABASE_BULK_ROWS_THRESHOLD` | `10000` | Row count that triggers bulk-access detection. |
| `SECVANTA_DHCP_LEASE_MIN_SECONDS` / `SECVANTA_DHCP_LEASE_MAX_SECONDS` | `60` / `2592000` | Accepted lease-duration bounds in seconds. |

## Optional integrations

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SECVANTA_AI_PROVIDER` | `gemini` | Selects `gemini` or `groq` for optional analysis. |
| `GEMINI_API_KEY` / `GEMINI_MODEL` | Unset / `gemini-3.6-flash` | Gemini credentials and model override. |
| `SECVANTA_IOC_IPS` | Empty | Comma-separated indicator IPs; the default indicator list is empty. |
| `SECVANTA_IOC_FILE` | Unset | File containing one indicator IP per line; `#` starts a comment. Combined with `SECVANTA_IOC_IPS`. In Compose, use a path accessible inside the container, such as a file mounted under `/app/data`. |
| `GROQ_API_KEY` / `GROQ_MODEL` | Unset / `llama-3.3-70b-versatile` | Groq credentials and model. |
| `VIRUSTOTAL_API_KEY` | Unset | Enables optional VirusTotal IP lookups. |
| `ABUSEIPDB_API_KEY` | Unset | Enables optional AbuseIPDB IP lookups. |
| `SECVANTA_WEBHOOK_URL` | Unset (off) | Optional HTTPS incident notification endpoint. |
| `SECVANTA_WEBHOOK_MIN_SEVERITY` | `HIGH` | Minimum incident severity to notify: `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. |
| `SECVANTA_WEBHOOK_SECRET` | Unset | Optional HMAC-SHA256 signing secret. |
| `SECVANTA_WEBHOOK_FORMAT` | `generic` | Payload format: compact JSON (`generic`) or plain-text Slack (`slack`). |
| `SECVANTA_PUBLIC_URL` | Unset | Optional dashboard base URL used for incident links. |
| `SECVANTA_DEMO_MODE` (`SENTINEL_DEMO_MODE`) | `false` | Enables operator-selected synthetic baseline seeding. |
| `SECVANTA_PROMPT_INJECTION_ENABLED` | `true` | Enables the corresponding detection rule; provider protections remain enabled regardless. |
| `SECVANTA_PROMPT_INJECTION_PATTERNS` | `[]` | JSON array of up to 100 additional non-empty literal phrases, each at most 500 characters. |

See [Outbound incident notifications](WEBHOOKS.md) for payload, delivery, and signature details.

## Build and helper-tool settings

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SECVANTA_WITH_ML` | `1` | Docker build argument. Set to `0` to omit scikit-learn and use the median/MAD fallback. It is not a runtime setting. |
| `SECVANTA_BASE_URL` | `http://127.0.0.1:8000` | Base URL used by `tools/live_smoke.py`. |
| `WEB_CONCURRENCY` | Unset | Deployment worker setting checked at startup; live coordination requires one application worker. |

Docker builds install `requirements-ml.txt` by default. Non-Docker installs remain ML-optional: `requirements.txt` does not install scikit-learn, while `requirements-ml.txt` opts in.
