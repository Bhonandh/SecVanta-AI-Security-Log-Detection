# SecVanta: AI-Driven Security Log Detection & Incident Analysis Platform

<p align="center">
  <strong>DETECT. ANALYZE. RESPOND.</strong><br />
  An AI-assisted SOC platform for security log detection, incident correlation, and investigation.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?logo=python" alt="Python" />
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
detection rules, correlates findings into incidents, and persists analysis history and
reports in SQLite.

Rather than treating every suspicious log entry as an isolated event, SecVanta analyzes activity across log sources, groups related alerts into incidents, and provides analysts with a centralized investigation dashboard. It combines deterministic, rule-based detection with optional AI-assisted analysis while retaining explainable detection results and original log lines.

### Why SecVanta?

* **Centralized log analysis:** Analyze a single source or mixed SSH, Apache, and structured JSONL submissions in one workspace.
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

## Key Features

### Live log simulator

Set `SECVANTA_LIVE_LOG_DIR` to an existing directory, then run:

```bash
python tools/simulate_logs.py --file simulated.log --scenario ssh_bruteforce --rate 5 --count 10 --seed 42
```

The file name is relative to that directory. Scenarios are `normal`,
`ssh_bruteforce`, `web_scan`, `sqli_probe`, and `password_spray`; `--rate`
is lines per second and `--count 0` runs until interrupted. The seed fixes
random choices, while timestamps always reflect the current time.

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

Defaults are configurable with `SENTINEL_STRUCTURED_DETECTION_WINDOW`,
`SENTINEL_DNS_QUERY_THRESHOLD`, `SENTINEL_DNS_TXT_QUERY_THRESHOLD`,
`SENTINEL_DNS_NXDOMAIN_THRESHOLD`, `SENTINEL_DATABASE_FAILED_LOGIN_THRESHOLD`,
`SENTINEL_DATABASE_BULK_ROWS_THRESHOLD`, `SENTINEL_DHCP_LEASE_MIN_SECONDS`, and
`SENTINEL_DHCP_LEASE_MAX_SECONDS`. DHCP IP conflicts and assignment changes are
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

Detection thresholds and windows are configurable via `SENTINEL_SSH_*` and `SENTINEL_APACHE_*` environment variables in `config.py`.
Timezone-naive syslog timestamps use `SENTINEL_LOG_TIMEZONE` (IANA timezone, default `UTC`). Set `SENTINEL_ALLOWED_ORIGINS` to a comma-separated list of trusted origins when deploying behind a forwarded host; same-origin checks remain enabled.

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

* Optional Gemini-powered incident analysis with validated structured output and a deterministic fallback when AI is unavailable.
* Legacy per-alert endpoint retains optional Groq compatibility.
* Confirmed rule-based MITRE ATT&CK mappings remain strictly separate from AI-suggested mappings.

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
    A[SSH Authentication Logs] --> C[Log Ingestion]
    B[Apache Access Logs] --> C
    N[EDR, DNS, DHCP and Database JSONL] --> C
    X[Mixed Analysis Lines] --> C
    C --> D[Parsing and Validation]
    D --> E[Security Detection Engines]
    E --> F[Alerts and Findings]
    F --> G[Incident Correlation]
    G --> H[Incident Management]
    H --> I[Deterministic Analysis]
    H --> J[Optional AI Investigation]
    J --> K[Structured AI Validation]
    I --> L[Security Dashboard]
    L --> M[Investigation and Reports]
