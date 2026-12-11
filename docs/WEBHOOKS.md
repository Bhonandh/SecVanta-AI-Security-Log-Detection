# Outbound incident notifications

Notifications are disabled unless `SECVANTA_WEBHOOK_URL` is set. Configure them
through environment variables (or `.env` for Compose); they are intentionally
not editable in the dashboard.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SECVANTA_WEBHOOK_URL` | Unset | HTTPS destination. URL credentials are rejected. |
| `SECVANTA_WEBHOOK_MIN_SEVERITY` | `HIGH` | Minimum severity: `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. |
| `SECVANTA_WEBHOOK_SECRET` | Unset | Optional HMAC-SHA256 signing key. |
| `SECVANTA_WEBHOOK_FORMAT` | `generic` | `generic` compact JSON or `slack` with a single plain-text `text` field. |
| `SECVANTA_PUBLIC_URL` | Unset | Optional public dashboard base URL used to build incident links. |

Compose forwards these variables to the application container. Keep the URL and
signing secret out of source control and logs. Live Settings displays only
whether delivery is configured, the destination hostname, the latest result,
and sent/failed/dropped/queued counters.

## Trigger and payload

SecVanta queues a notification when correlation creates an incident at or above
the minimum severity, when correlation raises an existing incident's severity,
or when an analyst raises severity. Dedupe is persisted per incident ID and
severity, so a repeated event does not create another delivery. The authenticated
`POST /api/notifications/test` route sends a clearly labeled test notification
and uses the shared per-client manual-analysis rate limit.

Incident payloads are compact and limited to 8 KiB. They contain the incident
ID, title, severity, risk score, entity counts and up to three top values per
entity type, confirmed rule MITRE IDs, rule/ML detection counts, first/last
seen timestamps, and an optional dashboard link. They never contain raw log
lines, evidence, analyst notes, or AI-generated text. Slack format carries the
same summary in one `text` property.

When a secret is configured, the request includes
`X-SecVanta-Signature: t=<unix-seconds>,v1=<hex>`. The hex value is the
lowercase SHA-256 HMAC of the UTF-8 secret over the ASCII timestamp, a literal
period (`.`), and the exact request-body bytes. Receivers should compare the
signature in constant time and reject stale timestamps.

## Delivery safeguards

Delivery runs on a background worker, outside the ingestion lock. Its queue is
bounded; when full, it drops the oldest queued item and increments the dropped
counter. Requests are limited to 10 attempts per minute, use a 5-second network
timeout, refuse redirects, and read at most 64 KiB of response data. Before
connecting, the worker resolves the hostname and rejects private, loopback,
link-local, reserved, multicast, and unspecified addresses. It connects to the
validated resolved address while retaining TLS certificate and hostname
verification, preventing a second DNS lookup from redirecting the connection.
Delivery failures retry up to three times with bounded exponential backoff and
do not fail or block ingestion.

The database retains a small delivery record containing timestamps, incident
ID/severity, HTTP status or error class, and attempt count. It does not store
the destination URL, request body, or signing secret.
