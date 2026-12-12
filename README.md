# SecVanta: AI-Driven Security Log Detection & Incident Analysis Platform

<p align="center">
  <strong>DETECT. ANALYZE. RESPOND.</strong><br />
  An AI-assisted SOC platform for security log detection, incident correlation, and investigation.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12%20tested-blue?logo=python" alt="Python 3.12 tested" />
  <img src="https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi" alt="FastAPI" />
  <img src="https://img.shields.io/badge/React-Frontend-61DAFB?logo=react" alt="React" />
  <img src="https://img.shields.io/badge/SQLite-Database-003B57?logo=sqlite" alt="SQLite" />
  <img src="https://img.shields.io/badge/AI-Assisted-8A2BE2" alt="AI Assisted" />
  <img src="https://img.shields.io/badge/Status-Active%20Development-orange" alt="Active Development" />
</p>

## Overview

SecVanta is a local, AI-assisted SOC investigation platform for SSH authentication,
Apache access, and documented synthetic EDR, DNS, DHCP, SQL Server Audit, and
PostgreSQL Audit events. It normalizes source records, runs deterministic evidence-based
detection rules, correlates findings into incidents, persists analysis history in
SQLite, and generates downloadable reports.

Rather than treating every suspicious log entry as an isolated event, SecVanta analyzes activity across log sources, groups related alerts into incidents, and provides analysts with a centralized investigation dashboard. It combines deterministic, rule-based detection with optional AI-assisted analysis while retaining explainable detection results and original log lines.

### Why SecVanta?

* **Centralized log analysis:** Analyze a single source or mixed SSH, Apache, and structured JSONL submissions in one workspace.
* **Live monitoring:** Tail allowlisted files, resume from persisted checkpoints, and view findings and incidents as they arrive.
* **Threat detection:** Detect authentication abuse, web attacks, endpoint behaviors, DNS indicators, DHCP conflicts, and database audit risks.
* **Incident correlation:** Group related alerts using IP addresses, accounts, hosts, domains, paths, and timestamps.
* **Persistent reports:** Reopen submissions with original input, per-line source attribution, counts, evidence, errors, and incident links.
* **AI-assisted investigation:** Generate structured incident analysis with a deterministic fallback.
* **Threat intelligence:** Enrich IP investigations using optional external intelligence providers.
* **Security reporting:** Download analysis history as JSON, CSV, or branded PDF; export incidents in the same formats.

> SecVanta is an actively developed local/demo prototype and is not a replacement for a production enterprise SIEM.

---

## Dashboard Preview

<p align="center">
  <img src="docs/login.png" alt="SecVanta Login" width="95%" /><br />
  <em>Authenticated login screen</em>
</p>

<p align="center">
  <img src="docs/overview.png" alt="SecVanta Security Dashboard" width="95%" /><br />
  <em>SecVanta security overview dashboard</em>
</p>

<p align="center">
  <img src="docs/incidents.png" alt="SecVanta Incident Investigation" width="95%" /><br />
  <em>Incident management and investigation</em>
</p>

---

## Getting started

The CI workflow tests Python 3.12 and Node.js 22. For local setup, install
Python, Node.js and npm; live tailing and the rotation simulator use Unix
file-descriptor operations, with the rotation demo requiring Linux.

```bash
git clone https://github.com/Bhonandh/SecVanta-AI-Security-Log-Detection.git
cd SecVanta-AI-Security-Log-Detection
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
npm --prefix frontend ci
npm --prefix frontend run build
test -e .env || cp .env.example .env
mkdir -p logs
```

Edit `.env` and replace `SECVANTA_PASSWORD` with a unique password of at least
12 characters. Start the server from the repository root:

```bash
python app.py
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) and sign in with
`SECVANTA_USERNAME` and `SECVANTA_PASSWORD`. Choose **Manual Analysis** to
paste or upload logs, or **Live Monitoring** to follow configured files.
The application serves the built frontend; rebuild it after frontend changes.

PyYAML is a runtime dependency for Sigma support under development. The
Sigma rule loader is not yet connected to live monitoring or the API.

For isolated local development only, `admin` is accepted when the environment
is explicitly set to `development`:

```bash
SECVANTA_ENV=development SECVANTA_PASSWORD=admin python app.py
```

HTTP Basic Authentication remains enabled. Do not set `SECVANTA_ENV=development`
on a production instance; production continues to require a password of at
least 12 characters.

### Docker Compose

With Docker and Compose installed, create `.env` from `.env.example` if it
does not exist, set a unique `SECVANTA_PASSWORD` of at least 12 characters,
then run:

```bash
docker compose up --build -d
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). Compose stores SQLite
data and live logs in separate named volumes. `docker compose down` stops the
service without removing those volumes. The container uses one application
worker and listens on all container interfaces; restrict host access as needed.
Docker builds install `requirements-ml.txt` by default, so
`GET /api/live/ml/status` reports `isolation_forest` when the image starts.
Set the build argument `SECVANTA_WITH_ML=0` to omit scikit-learn and use the
MAD fallback instead. For Compose, put `SECVANTA_WITH_ML=0` in `.env` before
building; for a direct build, run
`docker build --build-arg SECVANTA_WITH_ML=0 -t secvanta:no-ml .`. The argument
defaults to `1`. Non-Docker installs remain ML-optional: `requirements.txt`
does not install scikit-learn, while `requirements-ml.txt` opts in.

For a destructive, clean demo reset, see [the demo guide](docs/DEMO.md) and
[`scripts/demo_reset.sh`](scripts/demo_reset.sh). The script requires `.env`,
prints only sanitized configuration, and asks you to type `RESET` before
`docker compose down -v` removes the SQLite and live-log volumes. It seeds the
synthetic Apache baseline only when `SECVANTA_DEMO_MODE` is exactly `1`.

For local Docker testing only, override the environment from `.env` and bind
the published port to loopback:

```bash
SECVANTA_ENV=development SECVANTA_PASSWORD=admin SECVANTA_BIND_ADDRESS=127.0.0.1 \
  docker compose up --build -d
```

This keeps the `admin` password off external interfaces. Do not use this command
for production. Production defaults to `SECVANTA_ENV=production` and requires
at least 12 password characters; set `SECVANTA_BIND_ADDRESS` to the intended
host interface when deploying.

### Configuration

The application loads `.env` at startup without overwriting an existing variable
of the same name. For renamed settings, `SECVANTA_*` takes precedence over
`SENTINEL_*` even when its value is empty or the old name is set in the shell
and the new name is in `.env`. The legacy names remain supported when the new
name is absent, including `SENTINEL_DEMO_MODE`. Restart after changing settings.

| Variable | Purpose | Default |
| :--- | :--- | :--- |
| `SECVANTA_ENV` | Authentication policy; only local development accepts the exact password `admin` | `production` |
| `SECVANTA_BIND_ADDRESS` | Host interface for the Docker-published port | `0.0.0.0` |
| `SECVANTA_USERNAME` | HTTP Basic authentication username | `admin` |
| `SECVANTA_PASSWORD` | Authentication password; at least 12 characters except for exact `admin` in development | Unset; protected endpoints return 503 |
| `SECVANTA_SQLITE_FILE` | SQLite database path | `data/sentinel.db` |
| `SECVANTA_RETENTION_DAYS` | Opt-in cleanup age for live ingestion events, resolved alerts, closed analysis batches, and ML history | `0` (off) |
| `SECVANTA_LIVE_LOG_DIR` | Existing allowlisted directory for live files | Unset |
| `SECVANTA_HOST`, `SECVANTA_PORT` | Listener used by `python app.py` | `127.0.0.1`, `8000` |
| `SECVANTA_RATE_LIMIT`, `SECVANTA_RATE_WINDOW` | Ingestion rate limit and window in seconds | `60`, `60` |
| `SECVANTA_MAX_REQUEST_BODY_BYTES` | Maximum request body size across all routes | `6 MiB` |
| `SECVANTA_MAX_UPSTREAM_RESPONSE_BYTES` | Maximum body read from AI and threat-intelligence providers | `1 MiB` |
| `SECVANTA_MANUAL_ANALYSIS_RATE_LIMIT`, `SECVANTA_MANUAL_ANALYSIS_RATE_WINDOW` | Shared per-client limit for manual alert/incident analysis and intel lookups | `10`, `60` seconds |
| `SECVANTA_LOG_TIMEZONE` | IANA timezone for timezone-naive syslog timestamps | `UTC` |
| `SECVANTA_ALLOWED_ORIGINS` | Comma-separated additional trusted origins for API mutations | Unset |
| `SECVANTA_TRUSTED_PROXY` | Trust `X-Forwarded-Proto` when validating mutation request origins | `false` |
| `SECVANTA_INCIDENT_CORRELATION_WINDOW` | Incident correlation window in minutes | `60` |
| `SECVANTA_AI_PROVIDER` | Unified analysis provider (`gemini` or `groq`) | `gemini` |
| `SECVANTA_WEBHOOK_URL` | Optional HTTPS incident notification endpoint | Unset (off) |
| `SECVANTA_WEBHOOK_MIN_SEVERITY` | Minimum incident severity to notify | `HIGH` |
| `SECVANTA_WEBHOOK_SECRET` | Optional HMAC-SHA256 signing secret | Unset |
| `SECVANTA_WEBHOOK_FORMAT` | Webhook payload format (`generic` or plain-text Slack) | `generic` |
| `SECVANTA_PUBLIC_URL` | Optional dashboard base URL used for incident links | Unset |
| `SECVANTA_PROMPT_INJECTION_ENABLED` | Enable prompt-injection alerts (provider protections remain enabled) | `true` |
| `SECVANTA_PROMPT_INJECTION_PATTERNS` | JSON array of additional literal phrases, maximum 100 phrases of 500 characters each | `[]` |
| `SECVANTA_DEMO_MODE` | Enables operator-selected synthetic baseline seeding | `false` |
| `GEMINI_API_KEY`, `GEMINI_MODEL` | Optional Gemini key and model | Unset key; `gemini-2.0-flash` model |
| `GROQ_API_KEY`, `GROQ_MODEL` | Optional Groq key and model | Unset key; `llama-3.3-70b-versatile` model |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` | Optional IP threat-intelligence providers | Unset |

Compose explicitly passes its configured environment variables to the
container and overrides the SQLite and live-log paths; adding a variable to
`.env` alone does not pass an unlisted variable into the container. See
`config.py` for detection threshold and window settings.

When `SECVANTA_RETENTION_DAYS` is greater than zero, cleanup runs at startup
and every 24 hours in bounded transactions. It preserves the rolling live
batch, open incidents, tailer fingerprints, and the newest 20 ML baseline
buckets per entity. Raw rows in the `logs` table are not currently removed by
this policy.

### Security and data handling

The dashboard and protected API use HTTP Basic authentication. Use a trusted
local network or TLS termination; Basic credentials are not encrypted by
HTTP itself. Mutation requests with an `Origin` are checked against the host
or the configured allowlist. The public `/api/health` endpoint requires no
credentials. This prototype is not a hardened multi-user production service.
Origin checks compare scheme, host, and effective port. Set
`SECVANTA_TRUSTED_PROXY=true` only when SecVanta is behind a trusted reverse
proxy that overwrites `X-Forwarded-Proto`; otherwise that header is ignored.
Manual alert analysis, incident analysis, and IP-intelligence lookups share a
per-client rate limit. Their existing HTTP methods are unchanged.

Original log lines, findings, incidents, and live checkpoints are stored in
SQLite and can contain sensitive data; generated reports can contain the same
data. Limit access to the database, log directory, and exports. Optional AI
and intelligence providers send relevant investigation data to external services
when enabled; review their
privacy policies before configuring keys. Do not commit `.env` or credentials.
Outbound incident notification configuration, payload boundaries, delivery
behavior, and signature verification are documented in
[the webhook guide](docs/WEBHOOKS.md).

---

## Key Features

### Live monitoring

Set `SECVANTA_LIVE_LOG_DIR` in `.env` to an existing directory readable by the
application, then restart the app. Files must be relative to that directory;
traversal and symlinks are rejected. Configure files through the authenticated
API (replace `admin` with the configured username; curl prompts for the password):

```bash
mkdir -p logs
curl --user admin -X PUT http://127.0.0.1:8000/api/live/config \
  -H 'Content-Type: application/json' \
  -d '{"files":[{"path":"simulated.log","source":"auto"}]}'
curl --user admin -X POST http://127.0.0.1:8000/api/live/start
```

Sources are `ssh`, `apache`, or `auto`. The dashboard's **Live Monitoring**
view polls for status, findings and incidents; it can also start and stop a
configured monitor. The top-of-page mode switch preserves the manual draft,
and the selected mode is saved in browser local storage when available.
Configuration persists in SQLite. Monitoring that was
running at shutdown resumes on startup; explicit stop remains stopped.
The API also exposes `GET /api/live/status`, `GET /api/live/feed?since=0`,
and `POST /api/live/stop`. The feed uses an alert cursor (`next_id`); status
includes the latest 50 ingestion events. Run one application worker: the
ingestion lock, tailer, and anomaly state coordination are process-local. Startup
warns when `WEB_CONCURRENCY` or `--workers` specifies more than one worker.
Live anomaly alerts are capped at MEDIUM, have no confirmed MITRE mapping, and
use a five-minute per-IP cooldown. An incident gets one 10-point risk bonus
when a rule and ML alert share an IP or username within the correlation window;
the existing distinct-detection bonus also applies and the total remains capped
at 100. The model warms up per source and IP from clean one-minute event-time
buckets. Non-Docker installs can add `requirements-ml.txt` to enable
IsolationForest; otherwise the robust median/MAD fallback is used. Late events
stay in the log store but are not scored if their anomaly bucket has closed; an
ingestion notice records this. Rule evidence arriving later removes affected
buckets from the baseline.
Automatic incident triage is off by default. To enable or disable it without
reconfiguring files, send `PUT /api/live/config` with `{"ai_auto": true}` or
`{"ai_auto": false}`. When enabled with a provider key, incident details and
sample log evidence are sent to that external provider; review their data
handling before enabling it. An in-flight request cannot be recalled by
switching it off. Missing keys or provider failures produce a labelled
rule-based fallback. The worker debounces for two seconds, limits analysis to
six per minute, uses an eight-second socket timeout (not a total request
deadline) and keeps at most 1,000 incidents queued.
The `ai_prompt_injection` rule flags instruction-like content aimed at AI tools.
It decodes URLs twice, applies Unicode NFKC, removes invisible and bidi controls,
and matches case-insensitively. A match is LOW; three different patterns in one
line or two distinct events from one source within five event-time minutes make
it MEDIUM. Repeats during the cooldown upgrade the existing alert instead of
creating another. Legitimate structured `severity` and `risk_score` metadata
alone are not treated as forged instructions. These alerts have no confirmed
ATT&CK mapping.

Before a provider request, matching evidence lines and matching untrusted
values are replaced with a placeholder; other untrusted text is stripped of
control characters and enclosed in a random per-request delimiter. The count
reflects distinct evidence lines included in the prepared prompt; `null` means
no count is available, including rule-based fallback. Generated text is
filtered for URLs and Markdown links/images. An AI conclusion that conflicts
with HIGH or CRITICAL rule severity is flagged for review, not used to change
risk or confirmed mappings. Pattern matching is not a guarantee against every
prompt-injection technique; review provider data handling before use.
`python -m tools.try_provider --confirm-network` sends only
synthetic demo data to the selected provider; use `--provider groq` for Groq.
The authenticated Live AI & Anomalies view shows persisted anomaly evidence and
triage status. Set `SECVANTA_DEMO_MODE=true` to enable synthetic baseline seeding,
then select the target IP and SSH or Apache source. Synthetic buckets are marked
as demo data and can affect scoring for the selected entity. The future-event
counter is global, not per file. The score shown per IP comes from its latest
closed live bucket (SSH or Apache), not a continuously updated risk score.
`GET /api/live/ml/status`, `GET /api/live/anomalies?since=<id>`, and
`GET /api/live/ai/status` expose these views' data. AI analysis totals include
persisted manual and automatic analyses; fallback count is all-time. The
authenticated `POST /api/live/ml/seed-baseline` accepts `source_ip` and `source`
(`ssh_login` or `apache_access`) and is rejected unless demo mode is enabled.
Stop monitoring before replacing
the configuration. Only complete newline-terminated lines are processed;
missing files are watched for creation. Live data uses a rolling analysis
record rather than a history entry for each poll.

To generate logs locally, export the same directory and run:

```bash
export SECVANTA_LIVE_LOG_DIR="$PWD/logs"
python tools/simulate_logs.py --file simulated.log --scenario ssh_bruteforce --rate 5 --count 10 --seed 42
```

Scenarios are `normal`, `ssh_bruteforce`, `web_scan`, `sqli_probe`,
`password_spray`, `prompt_injection`, and `low_and_slow` (use an `auto`
source for mixed SSH/Apache traffic). `--rate` is lines per second; `--count 0`
runs until interrupted. The seed fixes random choices, while timestamps use the
current time. `normal` is intended to produce no alerts.

`low_and_slow` sends one successful Apache request from `192.0.2.100` per
configured Apache activity window plus one second, even if a faster rate is
requested. Its new paths and 2,048-byte responses are unusual relative to the
synthetic one-request, 123-byte baseline. To see the ML finding, first seed an
Apache baseline for that IP in demo mode and keep live monitoring running until
a later event closes the bucket. The scenario requires an Apache request
threshold of at least two; incompatible settings or configured injection
patterns are reported as errors. Use a dedicated test source: other traffic
from the same IP can affect rule thresholds and the baseline.

Run `python tools/evaluate_demo.py` to evaluate all scenarios, or add
`--scenario low_and_slow` to select one. The script uses temporary isolated
storage, seeds the evaluated entities, disables external lookups, and reports
rule and ML detections, simulated event-time to first detection, and the number
of ML alerts on normal traffic. The normal scenario uses different IPs, so
each evaluated source/IP is seeded individually before it is scored. This is
a synthetic demonstration, not an accuracy measurement or claim.

The staged rotation demo uses `--scenario rotation_demo --seed 42 --pause 2`;
add `--rotation-step 1` through `5` to run a single stage. Poll between
stages when stepping manually, and complete stages 1–3 within the configured
SSH detection window. It creates `.1` and `.copy` files and refuses to
overwrite them. It requires Linux `renameat2` support.

Docker Compose mounts a persistent `sentinel-live-logs` volume at
`/app/live-logs`; `.env`'s local directory setting is not used inside that
container. Configure `simulated.log` as above and generate inside the volume:

```bash
docker compose exec sentinelai python tools/simulate_logs.py \
  --file simulated.log --scenario ssh_bruteforce --rate 5 --count 10 --seed 42
```

#### Reliability and rotation

Offsets, device/inode identities and completed lines are checkpointed in the
same SQLite transaction as detection. While running, the tailer keeps the old
file open and drains renamed or unlinked files to EOF before switching. On
startup it searches the allowlisted directory for the stored device/inode and
resumes there if retained. If the old inode is missing, it starts the current
file at zero and reports `possible_gap`.

Copytruncate is best effort: a smaller size or changed head hash causes a
re-read from zero and a `possible_gap` event. An incomplete line left in a
rotated file is also reported as a possible gap. Ambiguous changes are
re-read where detectable and existing deduplication remains in effect.
Truncation followed by regrowth to identical head bytes between polls is
undetectable; unread data from an unlinked file cannot be recovered after
restart. Use create-based rotation with retained old files, and use a durable
forwarder if guaranteed delivery is required. The monitor reports oversized
unterminated lines as errors rather than silently discarding them.

### Security Log Ingestion

* SSH authentication, Apache access, synthetic JSONL sources, and mixed-source log ingestion via file upload, direct paste, or REST API.
* Synthetic demo-data generation with current timestamps.
* Full preservation of original raw log lines.
* Persistent analysis batches with submission-specific evidence, findings, and incident links.

### Analysis workspace and synthetic sources

The responsive dashboard places the Investigation Workspace beside Telemetry. The
workspace accepts SSH authentication and Apache combined/common access logs, plus
synthetic JSON Lines. Choose a single source or **Mixed Analysis**, paste/upload records,
and analyze them. Submission results appear in a same-page report dialog. Analysis
History reopens the saved result without rerunning detection; rename persists, and
deletion asks for confirmation and removes only batch metadata/links—not shared events,
alerts, or incidents. Reports can be downloaded as PDF, JSON, or CSV.

Mixed Analysis identifies each non-empty line independently, then invokes the matching
existing source parser and shared detection/correlation pipeline. SSH and Apache lines
are recognized from their log formats. JSONL routing uses source-specific field shapes;
database records should include `"engine":"sqlserver"` or `"engine":"postgresql"` when
their SQL syntax does not unambiguously identify the engine. Ambiguous records are
retained as **Unclassified Lines**, not guessed. Malformed lines whose source is
recognizable appear as source-labeled parsing errors. Submitted input, source
classification, line numbers, counts, event links, and original evidence are stored in
SQLite. Additive migrations preserve existing records; pre-migration batches do not have
recoverable original input.

Supported input is deliberately bounded:

* SSH authentication messages in the documented RFC 3164-style or ISO-timestamp syslog
  syntax, and Apache common/combined access-log lines.
* Single-line JSON objects or JSONL in the synthetic source schemas below.
* Single-line CSV records with a header containing `timestamp,source_ip,action`.
  Mixed submissions also require a `source` column using `edr`, `dns`, `dhcp`,
  `sqlserver`, or `postgresql`. Other columns use the same names as the JSON schema;
  booleans are `true`/`false` and numeric fields are decimal integers. A new header
  can start another CSV section. For example, paste both lines into Mixed Analysis:

  ```csv
  source,timestamp,source_ip,action,query_type,query_name
  dns,2024-02-01T10:00:00Z,192.0.2.10,query,A,host.malware.test
  ```

* Synthetic syslog envelopes with a `secvanta-<source>` program and a one-line JSON
  payload, for example:

  ```text
  <14>2024-02-01T10:00:00Z host secvanta-edr: {"timestamp":"2024-02-01T10:00:00Z","source_ip":"192.0.2.11","action":"event","process_name":"mimikatz.exe"}
  ```

CSV and structured syslog use the same validation and detectors as JSONL; the original
line is retained as evidence and normalized structured fields are persisted separately.
Headers and blank lines are recorded as ignored. Ambiguous source signals are retained
as unclassified; recognized invalid records appear as errors. These adapters do **not**
claim support for arbitrary vendor CSV, Windows Event XML, multiline JSON/CSV, native
database audit exports, or all syslog dialects. Convert such data to the documented
schema before submission. The heuristic SQL rules are not full SQL parsers and require
review and tuning; they ignore ordinary quoted literals and SQL comments but do not
understand every dialect-specific quoting or statement construct.

For `edr`, `dns`, `dhcp`, `sqlserver`, and `postgresql`, each line is a JSON object:

```json
{"timestamp":"2024-01-02T03:04:05Z","source_ip":"192.0.2.10","action":"process","user":"alice","host":"endpoint01","process_name":"powershell.exe","parent_process":"WINWORD.EXE","command_line":"powershell.exe"}
```

`timestamp` (ISO 8601 with timezone), `source_ip`, and `action` are required.
`user`, `host`, `path`, and `status` are optional; `status` is `success`, `failed`,
or `unknown`. Source fields are type-checked and normalized; the detector evaluates
process, query, lease, SQL, and authentication fields, never a supplied severity or
classification. Original JSONL lines are retained as evidence.

The following records are synthetic, use reserved `.test` names and documentation IP
addresses, and are intended to be pasted into the matching source in the Analysis
Workspace. The field objects below are merged with this required envelope; add a comma
and the listed fields before the closing brace. Each completed object is one JSONL line.
For example:

```json
{"timestamp":"2024-02-01T10:00:00Z","source_ip":"192.0.2.10","action":"event","user":"analyst","host":"endpoint01","process_name":"mimikatz.exe"}
```

Use `action:"query"` for DNS queries. Failed database login examples use
`action:"login"` and `operation:"login"`. For Mixed Analysis, include `engine` or a
recognized source-specific field set to identify database records reliably. Source
labels and outcomes are synthetic, not vendor-format compatibility claims.

| Source / rule | JSONL record fields to add |
| :--- | :--- |
| EDR suspicious process | `{"process_name":"mimikatz.exe"}` |
| EDR malware test hash | `{"sha256":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"}` (EICAR test indicator only) |
| EDR ransomware recovery inhibition | `{"process_name":"vssadmin.exe","command_line":"vssadmin delete shadows /all"}` |
| EDR encoded PowerShell | `{"process_name":"powershell.exe","command_line":"powershell -EncodedCommand SQBFAFgAIAAnAFMAWQBOAFQASABFAFQASQBDAF8AVABFAFMAVABfAE0AQQBSAEsARQBSACcA"}` (decodes to a harmless synthetic marker passed to `IEX`; do not execute) |
| EDR PowerShell execution-policy bypass | `{"process_name":"powershell.exe","command_line":"powershell.exe -ExecutionPolicy Bypass -File review.ps1"}` |
| EDR Office child process | `{"process_name":"powershell.exe","parent_process":"WINWORD.EXE"}` |
| EDR download-plus-execution command indicator | `{"process_name":"powershell.exe","command_line":"Invoke-WebRequest https://example.test/marker; IEX 'SYNTHETIC_TEST_MARKER'"}` (ingest as text; do not execute) |
| EDR unauthorized remote tool | `{"process_name":"anydesk.exe","authorized":false}` |
| EDR process injection | `{"operation":"WriteProcessMemory","target_process":"notepad.exe"}` |
| EDR persistence | `{"operation":"registry_set","registry_key":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"}` |
| EDR privilege escalation | `{"operation":"token_elevation","previous_integrity_level":"medium","integrity_level":"high"}` |
| EDR endpoint-isolation response | `{"operation":"isolate_endpoint","status":"success"}` |
| DNS synthetic indicator domain | `{"action":"query","query_type":"A","query_name":"host.malware.test"}` |
| DNS long-label tunneling indicator | `{"action":"query","query_type":"TXT","query_name":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.test"}` (40 `a` characters before the suffix) |
| DNS DGA-like label | `{"action":"query","query_type":"A","query_name":"bcdfghjklmnpqrstvwxyzbcdf.example.test"}` |
| DNS query-volume threshold | Submit 25 unique `action:"query"` lines for the same `source_ip` within five minutes, each with a distinct `query_name`, such as `q0.example.test` through `q24.example.test`. Response records and incomplete queries do not count. |
| DNS unusual TXT burst | Submit 10 unique TXT query lines from one `source_ip` within five minutes; use distinct names such as `txt0.example.test` through `txt9.example.test`. |
| DNS NXDOMAIN burst | Submit 10 unique `action:"query"` lines from one `source_ip` within five minutes with `query_type:"A"`, `response_code:"NXDOMAIN"`, and distinct names. |
| DHCP unexpected MAC/IP change | Submit two `operation:"assign"` records for the same `mac` with different `assigned_ip` values within five minutes. |
| DHCP conflicting IP assignment | Submit two `operation:"assign"` records with the same `assigned_ip` and different valid MAC addresses. |
| DHCP rogue server | `{"operation":"offer","server_id":"192.0.2.1","authorized":false}` |
| DHCP suspicious lease | `{"operation":"assign","lease_seconds":30}` (default minimum is 60 seconds); `{"operation":"assign","lease_seconds":2592001}` exceeds the default maximum. |
| SQL Server failed-login burst | Submit five unique records with `{"operation":"login","user":"app_user","status":"failed"}` from one IP within five minutes. Give each line a distinct `attempt` field to avoid exact-record deduplication. |
| SQL Server privilege change | `{"sql":"ALTER SERVER ROLE sysadmin ADD MEMBER analyst"}` |
| SQL Server bulk export | `{"sql":"bcp dbo.records out records.dat -c"}` |
| SQL Server suspicious command | `{"sql":"EXEC xp_cmdshell 'whoami'"}` |
| SQL Server destructive operation | `{"sql":"TRUNCATE TABLE dbo.sessions"}` |
| SQL Server denied sensitive access | `{"sql":"SELECT * FROM dbo.customer_secrets","object":"dbo.customer_secrets","sensitive":true,"access_denied":true}` |
| SQL Server unauthorized successful sensitive access | `{"sql":"SELECT * FROM dbo.customer_secrets","object":"dbo.customer_secrets","sensitive":true,"status":"success","authorized":false}` |
| SQL Server bulk data access | `{"sql":"SELECT * FROM dbo.audit_events","affected_rows":10000}` (default threshold is 10,000 rows) |
| PostgreSQL failed-login burst | Submit five unique records with `{"operation":"login","user":"app_user","status":"failed"}` from one IP within five minutes; use a distinct `attempt` value on each line. |
| PostgreSQL privilege escalation | `{"sql":"ALTER ROLE analyst WITH SUPERUSER"}` |
| PostgreSQL bulk export | `{"sql":"COPY (SELECT * FROM public.records) TO '/tmp/records.csv'"}` |
| PostgreSQL suspicious command | `{"sql":"COPY (SELECT 1) TO PROGRAM 'cat'"}` (synthetic text only; do not execute) |
| PostgreSQL destructive operation | `{"sql":"TRUNCATE TABLE public.sessions"}` |
| PostgreSQL denied sensitive access | `{"sql":"SELECT * FROM public.customer_secrets","object":"public.customer_secrets","sensitive":true,"access_denied":true}` |
| PostgreSQL unauthorized successful sensitive access | `{"sql":"SELECT * FROM public.customer_secrets","object":"public.customer_secrets","sensitive":true,"status":"success","authorized":false}` |
| PostgreSQL bulk data access | `{"sql":"SELECT * FROM public.audit_events","affected_rows":10000}` |

Defaults are configurable with `SECVANTA_STRUCTURED_DETECTION_WINDOW`,
`SECVANTA_DNS_QUERY_THRESHOLD`, `SECVANTA_DNS_TXT_QUERY_THRESHOLD`,
`SECVANTA_DNS_NXDOMAIN_THRESHOLD`, `SECVANTA_DATABASE_FAILED_LOGIN_THRESHOLD`,
`SECVANTA_DATABASE_BULK_ROWS_THRESHOLD`, `SECVANTA_DHCP_LEASE_MIN_SECONDS`, and
`SECVANTA_DHCP_LEASE_MAX_SECONDS`. DHCP IP conflicts and assignment changes are
correlated over the configured structured window. Synthetic heuristics are explainable
indicators, not proof of compromise, and may need tuning for a real environment. An
endpoint-isolation record is a response action and has no ATT&CK mapping.
Windows, firewall, and VPN formats are not yet supported.

Authenticated API clients can create single-source or mixed batches using
`POST /api/analysis?source=ssh` (or `source=mixed`)
(JSON `{"text":"..."}`, form text, or file upload); use `GET /api/analysis` and
`GET /api/analysis/{id}` for history/results, `PATCH /api/analysis/{id}` with
`{"name":"..."}` to rename, and `DELETE /api/analysis/{id}` to remove history.
Download a saved analysis with
`GET /api/analysis/{id}/export/{pdf|json|csv}`. The report contains source counts,
original input with line/source labels, findings, matched evidence, incidents, and
parsing errors.
Duplicate-only submissions do not generate alerts again. Events without new findings
include duplicates and cooldown-suppressed events and should not be treated as cleared.
Legacy ingestion, demo, and simulation responses also return `batch_id`. Detection
windows include earlier persisted events; evidence identifies each event's originating
batch. Incident snapshots capture severity, status, risk score, summary and entities
at analysis time; current incident links remain separate. Existing batches created before
this migration cannot reconstruct historical incident snapshots, and events without a
surviving original batch link have unknown provenance.

Telemetry uses authenticated `GET /api/dashboard/event-counts` for persisted counts by
normalized event type and `GET /api/dashboard/records?kind=events&source=...` for the
corresponding searchable, paginated records. Counts include all persisted records of that
type, including generic or simulated events.

### Multi-Engine Threat Detection

Detection thresholds and windows are configurable via `SECVANTA_SSH_*` and `SECVANTA_APACHE_*` environment variables in `config.py`.
Timezone-naive syslog timestamps use `SECVANTA_LOG_TIMEZONE` (IANA timezone, default `UTC`). Set `SECVANTA_ALLOWED_ORIGINS` to a comma-separated list of trusted origins when deploying behind a forwarded host; same-origin checks remain enabled.

| Detection Category | Capabilities |
| :--- | :--- |
| **SSH Authentication** | Brute force, password spraying, invalid-user abuse |
| **Authentication Correlation** | Successful login after repeated failures, multi-account and multi-IP activity |
| **Web Application Attacks** | SQL injection, XSS, directory traversal, LFI |
| **Web Server Anomalies** | Sensitive path access, suspicious HTTP methods, 404 bursts |
| **Traffic Anomalies** | Request bursts and server-error bursts |
| **Network Activity** | Port scanning and suspicious data transfer |
| **Host Compromise Indicators** | IOC matching, privilege escalation, lateral movement |
| **EDR (synthetic JSONL)** | Suspicious process names and commands, validated encoded PowerShell, test-hash IOC, persistence, process injection, token elevation, unauthorized remote tools, and isolation events |
| **DNS (synthetic JSONL)** | Reserved test-domain indicators, long-label/DGA-like indicators, query/TXT/NXDOMAIN bursts |
| **DHCP (synthetic JSONL)** | MAC/IP reassignment and conflicts, explicitly unauthorized servers, lease-duration anomalies |
| **SQL Server Audit (synthetic JSONL)** | Failed-login bursts, privilege changes, SQL tautology injection, exports and suspicious queries, destructive statements, marked sensitive reads, row-count-based bulk access |
| **PostgreSQL Audit (synthetic JSONL)** | Failed-login bursts, role privilege changes, SQL tautology injection, exports and risky file/program functions, destructive statements, marked sensitive reads, row-count-based bulk access |

Database tautology detection inspects SQL text for `OR 1=1` and quoted
`OR 'x'='x'`-style predicates; a plain `UNION SELECT` is not sufficient by itself.
Verify it with `{"sql":"SELECT id FROM users WHERE id = 0 OR 1=1"}` for either
database source. Normal selects and ordinary unions do not match this rule.

### Incident Correlation and Management

* Correlates alerts by source IP, account, host, request path, and alert timing.
* Deterministic, explainable risk scoring and severity management.
* Analyst notes, audit history, and false-positive classification.
* **Supported states:** `New` · `Open` · `Investigating` · `Resolved` · `False Positive`

### AI-Assisted Security Investigation

* Optional Gemini (default) or Groq incident and per-alert analysis with validated structured output and a deterministic fallback when unavailable.
* Confirmed rule-based MITRE ATT&CK mappings remain strictly separate from AI-suggested mappings.

### How the AI works

* **Deterministic:** Rules match fixed signatures and thresholds; incident
  correlation, risk scores, the rule/ML overlap bonus, and confirmed MITRE ATT&CK
  mappings are computed without an LLM. The configured IP indicators in
  `config.py` are static examples, not a current threat feed.
* **ML:** Live SSH and Apache events are grouped into one-minute event-time
  buckets per source IP and compared with that entity's persisted baseline.
  The optional scikit-learn Isolation Forest combines with robust median/MAD
  deviation; without scikit-learn, median/MAD alone is used. Feature
  explanations compare values to baselines, not model feature attributions.
  Entities need 20 baseline buckets by default before scoring; rule-tainted
  and alerted buckets are excluded from learning. ML alerts have no confirmed
  MITRE mapping.
* **LLM:** When configured and requested, Gemini or Groq generates triage
  explanations and suggested actions and may suggest MITRE techniques.
  The LLM cannot change deterministic risk or confirmed mappings. Without a
  key or on failure, the result is labelled **Rule-based fallback**.

The demo baseline and evaluation are synthetic, not a measurement of
real-world performance. Warm-up, limited per-entity history and changes in
traffic affect results; this project makes no accuracy claims.

### Threat Intelligence Enrichment

* Optional cached lookups for **VirusTotal** and **AbuseIPDB** with source provenance.
* Reports unavailable status honestly when provider data is missing rather than fabricating verdicts.

### Investigation Dashboard & Reporting

* React + Vite dashboard featuring KPI dialogs, source telemetry, a same-page mixed-source Analysis Workspace, persistent history, incident workflows, and AI analysis.
* Authenticated **JSON**, **CSV**, and **PDF** exports for individual analyses, incidents, or the full incident dataset.

---

## How SecVanta Works

```mermaid
flowchart TD
    A[Manual paste or upload] --> C[Log Ingestion]
    B[Live files and checkpoints] --> C
    N[SSH, Apache and structured sources] --> A
    S[SSH, Apache and mixed-source lines] --> B
    C --> D[Parsing and Validation]
    D --> E[Security Detection Engines]
    E --> F[Alerts and Findings]
    F --> G[Incident Correlation]
    G --> H[Incident Management]
    H --> I[Deterministic Analysis]
    H --> J[Optional AI Investigation]
    J --> K[Structured AI Validation]
    I --> L[Security Dashboard]
    K --> L
    L --> M[Investigation and Reports]
```

Manual submissions and live batches use the same ingestion, rule detection,
and incident correlation pipeline. Detection windows use event timestamps,
and duplicate evidence is not treated as a new event. Live ingestion retains
file and line provenance for evidence. Detection and correlation do not
depend on an AI provider.

## API reference

The authenticated interactive reference is available at
[http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs), with its schema at
`/openapi.json`. All `/api` endpoints except `/api/health` require HTTP Basic
authentication. The following are the main workflows:

| Method and path | Purpose |
| :--- | :--- |
| `GET /api/health` | Public health check |
| `POST /api/analysis?source=...` | Analyze pasted text or an uploaded file |
| `GET /api/analysis` / `GET /api/analysis/{id}` | List or reopen analysis history |
| `PATCH` / `DELETE /api/analysis/{id}` | Rename or delete a history entry |
| `GET /api/analysis/{id}/export/{pdf\|json\|csv}` | Download an analysis |
| `PUT /api/live/config` | Configure relative watched paths and their sources |
| `POST /api/live/start` / `POST /api/live/stop` | Start or stop the live worker |
| `GET /api/live/status` | Read progress, file offsets, errors, lag and ingestion events |
| `GET /api/live/feed?since=0` | Poll live alert/incident pairs using the returned `next_id` |
| `GET /api/logs` / `GET /api/alerts` | Query persisted events or alerts |
| `GET /api/incidents` / `GET /api/incidents/{id}` | List or inspect incidents |
| `PATCH /api/incidents/{id}` / `POST /api/incidents/{id}/notes` | Update an incident or add a note |
| `POST /api/incidents/{id}/analyze` | Run optional AI-assisted or fallback analysis |
| `GET /api/reports/{pdf\|json\|csv}` | Export incidents; optionally filter by `incident_id` or `status` |

For example, to submit an SSH line, replace `admin` if needed; curl prompts
for the password:

```bash
curl --user admin 'http://127.0.0.1:8000/api/analysis?source=ssh' \
  -H 'Content-Type: application/json' \
  -d '{"text":"2026-01-02T03:04:05Z host sshd[1000]: Failed password for admin from 192.0.2.1 port 50000 ssh2"}'
```

Uploaded log/paste payloads are limited to 5 MiB, and all HTTP request bodies
have a global 6 MiB cap (configurable with `SECVANTA_MAX_REQUEST_BODY_BYTES`).
A single failure is not expected to trigger the default brute-force threshold;
use current event timestamps and enough distinct lines when testing
window-based rules.

## Development and tests

Install the backend development dependencies and frontend packages, then run
the same build and test commands used by CI:

```bash
python -m pip install -r requirements-dev.txt
npm --prefix frontend ci
npm --prefix frontend run build
npm --prefix frontend test
pytest -q
```

The React app uses same-origin `/api` requests. The Vite configuration does
not define an API proxy, so the built frontend served by FastAPI is the
straightforward way to exercise the complete application locally.

### Project layout

| Path | Responsibility |
| :--- | :--- |
| `app.py`, `config.py` | FastAPI routes, authentication, shared pipeline and settings |
| `collectors/` | SSH, Apache, structured and mixed-source parsing |
| `detections/`, `alerts/` | Rule-based detection and alert handling |
| `incidents/` | Incident correlation and management |
| `database/` | SQLite storage, migrations and analysis history |
| `live/` | Checkpointed file tailing and live worker lifecycle |
| `ai_engine/`, `intelligence/` | Optional investigation and IP intelligence providers |
| `frontend/` | React dashboard and frontend tests |
| `tools/`, `tests/` | Live-log simulator and backend tests |
| `docs/PHASE1.md` | Live-monitoring scope and reliability contract |

## Troubleshooting

* **Login or API returns 503:** in production, set `SECVANTA_PASSWORD` to at
  least 12 characters; local testing may explicitly use `SECVANTA_ENV=development`
  with `SECVANTA_PASSWORD=admin`.
* **Frontend is not built:** run `npm --prefix frontend ci` followed by
  `npm --prefix frontend run build`, then reload the page.
* **Live monitoring will not start:** create the configured live directory,
  ensure the application can read it, and configure at least one relative
  file path through the API. Stop the monitor before changing its files.
* **No live finding:** make sure the writer appends newline-terminated lines
  in a supported format and source, check status for errors and lag, and use
  event timestamps and counts that satisfy the relevant detection window.
* **Possible gap reported:** inspect ingestion events and retained rotated
  files; see [Reliability and rotation](#reliability-and-rotation). A gap
  warning is not a guarantee that lost data can be recovered.

## License

SecVanta is distributed under the [MIT License](LICENSE).
