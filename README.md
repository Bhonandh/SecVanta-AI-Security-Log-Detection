# SecVanta: AI-Driven Security Log Detection & Incident Analysis Platform

SecVanta is a local security-log analysis platform for SSH, Apache, and structured event data. It combines evidence-based rules, incident correlation, and optional machine-learning and language-model assistance.

## What it does

- Analyzes pasted, uploaded, and live SSH, Apache, and structured JSONL logs.
- Detects suspicious activity with configurable, explainable rules.
- Groups related findings into incidents for investigation.
- Preserves source records and evidence in a local SQLite database.
- Provides a dashboard, analysis history, and JSON, CSV, and PDF exports.
- Offers optional anomaly detection, AI-assisted explanations, and threat-intelligence lookups.

## How detection works

- Rules detect known patterns and threshold-based activity; confirmed findings do not depend on AI.
- The port scan, SQL injection and XSS on `web_request`, privilege escalation, and data exfiltration detectors are demo-event rules: they match synthetic event types, not parsed SSH or Apache logs. Apache has separate SQL injection and XSS rules.
- Optional ML flags unusual live behavior relative to an entity's baseline.
- Optional LLM explains findings and suggests actions only; evaluation is synthetic, with no accuracy claim.

## Quick start

Requirements: Docker and Docker Compose.

```bash
git clone https://github.com/Bhonandh/SecVanta-AI-Security-Log-Detection.git
cd SecVanta-AI-Security-Log-Detection
cp .env.example .env
```

Set `SECVANTA_PASSWORD` in `.env` to a unique password of at least 12 characters, then run:

```bash
docker compose up --build
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) and sign in with the username and password from `.env`.

## Important settings

| Setting | Purpose | Default |
| :--- | :--- | :--- |
| `SECVANTA_ENV` | Authentication policy; use `production` outside local development | `production` |
| `SECVANTA_USERNAME` | HTTP Basic authentication username | `admin` |
| `SECVANTA_PASSWORD` | Password for the dashboard and protected API | Unset; set before startup |
| `SECVANTA_SQLITE_FILE` | SQLite database location | `data/sentinel.db` |
| `SECVANTA_LIVE_LOG_DIR` | Existing directory allowed for live log files | Unset |
| `SECVANTA_AI_PROVIDER` | Optional analysis provider: `gemini` or `groq` | `gemini` |
| `GEMINI_MODEL` | Gemini model override | `gemini-3.6-flash` |
| `SECVANTA_IOC_IPS` / `SECVANTA_IOC_FILE` | Comma-separated indicator IPs / file containing one IP per line | Empty |
| `SECVANTA_TRUSTED_SOURCES` | Comma-separated bastion IPs or CIDRs excluded from SSH multi-account and multi-IP rules | Empty |

See [Configuration](docs/CONFIGURATION.md) for all environment variables, detection thresholds, and deployment behavior.

## Live monitoring

- Set `SECVANTA_LIVE_LOG_DIR` to an existing readable directory; Docker uses a persistent volume.
- Configure relative file paths and their source (`ssh`, `apache`, or `auto`) in Live Monitoring.
- Only complete newline-terminated records are processed; missing watched files are monitored for creation.
- Configuration and checkpoints persist in SQLite; one application worker is supported.
- Use retained-file rotation for best reliability; see [Live monitoring details](docs/LIVE.md) for gaps and limits.

## Supported input

- SSH authentication messages and Apache common or combined access-log lines.
- Structured JSONL for EDR, DNS, DHCP, SQL Server, and PostgreSQL event schemas.
- Mixed analysis identifies each non-empty line and routes it to a matching parser.
- Single-line CSV is supported with the documented header and source fields.
- Ambiguous records are retained as unclassified; recognizable invalid records are reported as parsing errors.
- Structured and CSV formats are adapters for documented schemas, not general vendor-export parsers.

## Data and security

The dashboard and protected API use HTTP Basic authentication. Compose binds to `127.0.0.1` by default. To expose it on other interfaces, set `SECVANTA_BIND_ADDRESS=0.0.0.0` and use a TLS reverse proxy; Basic credentials are not encrypted by HTTP itself. The public `/api/health` endpoint requires no credentials.

Original records, findings, incidents, live checkpoints, and generated reports can contain sensitive data. Limit access to the database, live-log directory, and exports. Optional AI and intelligence providers receive relevant investigation data when enabled; review their data policies before configuring provider keys. Do not commit `.env` or credentials.

This is a local/demo prototype, not a hardened multi-user production service. Review [configuration and deployment behavior](docs/CONFIGURATION.md) before exposing an instance beyond a trusted local network.

## Further documentation

- [SecVanta landing page](https://Bhonandh.github.io/SecVanta-AI-Security-Log-Detection/)
- [Configuration reference](docs/CONFIGURATION.md)
- [Live monitoring and rotation contract](docs/LIVE.md)
- [Outbound notifications](docs/WEBHOOKS.md)
- [Demo guide](docs/DEMO.md)
- The authenticated API reference is available at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs) after startup.

## Author

Built by Bhonandh Kandru

## License

SecVanta is distributed under the [MIT License](LICENSE).
