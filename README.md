# SecVanta: AI-Driven Security Log Detection & Incident Analysis Platform

A defensive SOC prototype that ingests SSH authentication and Apache access logs, detects suspicious behavior, correlates findings into incidents, and supports analyst investigation. Parsed events retain their original log lines. The platform is designed for local/demo use; it is not a replacement for a production SIEM.

![SecVanta Login](docs/login.png)

## Architecture and implemented features

- **API:** FastAPI with Pydantic request validation, protected API documentation, and HTTP Basic authentication.
- **Dashboard:** React, Vite, and browser-side charts using live API data. It includes overview metrics, searchable/filterable SSH and Apache events, findings, incident lists/details, upload/paste forms, notes, AI analysis, and report downloads.
- **Storage:** SQLite (`data/sentinel.db` by default) for logs, alerts, incidents, notes/history, intelligence, and AI analyses. On first startup, an existing legacy JSON file (`data.json` or `SENTINEL_DATA_FILE`) is imported transactionally and left untouched.
- **Detection:** Existing port-scan, IOC, SQLi/XSS, privilege-escalation, lateral-movement, and data-transfer rules, plus SSH brute force, password spraying, invalid-user abuse, success-after-failures, multi-account and multi-IP rules. Apache rules cover SQLi, XSS, traversal/LFI, sensitive paths, suspicious methods, 404 bursts, request bursts, and server-error bursts. Thresholds/windows are configurable with `SENTINEL_SSH_*` and `SENTINEL_APACHE_*` variables in `config.py`.
- **Incidents:** Entity/time correlation across IP, account, host, path, and alert time; incident states New, Open, Investigating, Resolved, and False Positive; persisted notes, history, severity updates, and deterministic explainable risk scores.
- **Analysis and enrichment:** Optional Gemini incident analysis with validated structured output and deterministic fallback; the legacy per-alert endpoint retains optional Groq compatibility. Confirmed rule-based MITRE ATT&CK mappings remain distinct from AI suggestions. VirusTotal and AbuseIPDB are optional, cached, provenance-bearing lookups; without provider results the app reports unavailable rather than fabricating a verdict.
- **Reports:** Authenticated incident/all-incident JSON, CSV, and PDF exports.

![SecVanta Overview](docs/overview.png)

![SecVanta Incidents](docs/incidents.png)

## Setup and run locally

Requires Python 3.10+ and Node.js 22+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env` and set a unique `SENTINEL_PASSWORD` of at least 12 characters before starting. Build and serve the React dashboard from FastAPI:

```bash
cd frontend
npm ci
npm run build
cd ..
uvicorn app:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` and sign in with `SENTINEL_USERNAME` and `SENTINEL_PASSWORD`. API docs are at `/docs` and require the same credentials. `python app.py` also starts Uvicorn using `SENTINEL_HOST` and `SENTINEL_PORT`.

### Environment variables

- **Required for protected API use:** `SENTINEL_USERNAME`, `SENTINEL_PASSWORD`.
- **Storage/listener:** `SENTINEL_SQLITE_FILE`, `SENTINEL_DATA_FILE` (legacy JSON import path), `SENTINEL_HOST`, `SENTINEL_PORT`.
- **AI:** `GEMINI_API_KEY`, optional `GEMINI_MODEL` (defaults to `gemini-2.0-flash`); legacy per-alert analysis can use `GROQ_API_KEY`. No AI key is needed for fallback analysis or demo data.
- **Threat intelligence:** `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`.
- **Rate limit:** `SENTINEL_RATE_LIMIT`, `SENTINEL_RATE_WINDOW`.
- **Incident correlation:** `SENTINEL_INCIDENT_CORRELATION_WINDOW` (minutes; defaults to 60).
- **SSH detection:** `SENTINEL_SSH_BRUTE_FORCE_THRESHOLD`, `SENTINEL_SSH_BRUTE_FORCE_WINDOW`, `SENTINEL_SSH_PASSWORD_SPRAY_THRESHOLD`, `SENTINEL_SSH_PASSWORD_SPRAY_WINDOW`, `SENTINEL_SSH_INVALID_USER_THRESHOLD`, `SENTINEL_SSH_INVALID_USER_WINDOW`, `SENTINEL_SSH_SUCCESS_FAILURE_THRESHOLD`, `SENTINEL_SSH_SUCCESS_FAILURE_WINDOW`, `SENTINEL_SSH_MULTI_ACCOUNT_THRESHOLD`, `SENTINEL_SSH_MULTI_IP_THRESHOLD`, `SENTINEL_SSH_MULTI_ACTIVITY_WINDOW`.
- **Apache detection:** `SENTINEL_APACHE_SENSITIVE_PATH_THRESHOLD`, `SENTINEL_APACHE_SENSITIVE_PATH_WINDOW`, `SENTINEL_APACHE_SIGNATURE_WINDOW`, `SENTINEL_APACHE_SUSPICIOUS_METHOD_THRESHOLD`, `SENTINEL_APACHE_404_THRESHOLD`, `SENTINEL_APACHE_REQUEST_THRESHOLD`, `SENTINEL_APACHE_ERROR_THRESHOLD`, `SENTINEL_APACHE_ACTIVITY_WINDOW`.

## API usage

All `/api/*` endpoints except `/api/health` require HTTP Basic authentication. Main routes include:

- `GET /api/stats`, `/api/logs`, `/api/alerts`, `/api/incidents`
- `POST /api/ingest`, `/api/ingest/ssh`, `/api/ingest/apache`, `/api/demo/ingest`
- `GET /api/incidents/{id}`; `PATCH /api/incidents/{id}`; `POST /api/incidents/{id}/notes` and `/analyze`
- `GET /api/reports/{json|csv|pdf}?incident_id=...`
- `GET /api/intel/{ip}`, `/api/intel/all`; `GET /api/health`

For uploads, submit a multipart field named `file`; for pasted log text, submit JSON such as `{"text":"..."}`. Uploads are limited to 5 MiB. Responses include parsed, ignored, duplicate, and error counts. API schemas are available through the authenticated Swagger UI at `/docs`.

```bash
curl -u "$SENTINEL_USERNAME:$SENTINEL_PASSWORD" http://127.0.0.1:8000/api/stats
curl -u "$SENTINEL_USERNAME:$SENTINEL_PASSWORD" -F "file=@demo/ssh_auth.log" http://127.0.0.1:8000/api/ingest/ssh
```

## Demo workflow

1. Set `SENTINEL_PASSWORD`, install dependencies, and build the frontend.
2. Start the app and sign in.
3. Select **Load demo data**. This creates fresh synthetic SSH and Apache lines and submits them through the same parsers, storage, detection, and incident-correlation flow. It works without Gemini or threat-intelligence keys.
4. Open an incident to inspect evidence, deterministic risk factors, notes/history, optional AI analysis, and report downloads.

Static parser samples are in `demo/ssh_auth.log` and `demo/apache_access.log`; their timestamps are illustrative. The dashboard demo action generates current timestamps so the time-window detections trigger reliably.

## Docker

Set secrets in `.env` (copy `.env.example`, then replace the placeholder password), then run:

```bash
docker compose up --build
```

The service listens on port 8000, serves the production React build, and stores SQLite data in the persistent `sentinel-data` volume. The compose health check calls `/api/health`. Docker must be installed to build/run this setup.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
cd frontend && npm ci && npm run build
```

The test suite covers existing API/detection behavior, JSON-to-SQLite import, SSH/Apache parsing and detection, deduplication, correlation/risk factors, incident history, authentication, report formats, and mocked AI/intelligence providers. The React production bundle is built with Vite.

## Screenshots

No screenshots are currently checked into the repository. Capture the dashboard and an incident detail view after launching the demo workflow.

## Security notes and limitations

- Use a unique password of at least 12 characters and terminate TLS at a trusted reverse proxy before any network exposure. Failed Basic-auth attempts are throttled. Authentication is a single configured account; there are no user roles, MFA, or multi-analyst identity management.
- Provider keys are read from environment variables and are never returned by API routes. Gemini and intelligence requests use bounded timeouts; provider outages fall back or report unavailable. The heuristic detections can produce false positives and require analyst validation.
- SQLite is appropriate for this single-instance prototype. Multi-worker/high-volume deployments need a server database, shared rate limiting, retention controls, and operational monitoring.
- The JSON importer is one-time and preserves the source JSON file. Back up the SQLite volume before upgrades or manual edits.

## Roadmap

- I'm Soon adding role-based access, MFA, audit administration, and stronger deployment/TLS automation.
- Expand collectors beyond uploaded SSH/Apache files and add richer baseline-based correlation and risk calibration.
- Improve provider retry/backoff controls, intelligence refresh workflows, and analyst-configurable MITRE rules.
- Add workflow assignment, bulk case operations, retention policies, and production-scale storage/observability.
- Any Inputs 
