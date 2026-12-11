#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

die() {
  printf 'Error: %s\n' "$1" >&2
  exit 1
}

for command in docker python3 curl; do
  command -v "$command" >/dev/null 2>&1 || die "Required command not found: $command"
done

[[ -f .env ]] || die "Missing .env. Create it from .env.example and set a unique SECVANTA_PASSWORD."
[[ -f docker-compose.yml ]] || die "docker-compose.yml is missing from the repository root."

if ! CONFIG_SUMMARY="$(
  docker compose config --format json 2>/dev/null |
    python3 -c '
import json
import re
import sys

MAX_CONFIG_BYTES = 1024 * 1024

try:
    raw_config = sys.stdin.buffer.read(MAX_CONFIG_BYTES + 1)
    if len(raw_config) > MAX_CONFIG_BYTES:
        sys.exit(2)
    config = json.loads(raw_config)
    environment = config["services"]["sentinelai"]["environment"]
except (KeyError, TypeError, ValueError):
    sys.exit(2)

def safe_label(value, fallback):
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", value):
        return value
    return fallback

password = environment.get("SECVANTA_PASSWORD", "")
password_ok = isinstance(password, str) and len(password) >= 12
demo_mode = "yes" if environment.get("SECVANTA_DEMO_MODE") == "1" else "no"
provider = safe_label(environment.get("SECVANTA_AI_PROVIDER", "gemini"), "invalid")
gemini_model = safe_label(environment.get("GEMINI_MODEL", "gemini-2.0-flash"), "invalid")
groq_model = safe_label(environment.get("GROQ_MODEL", "llama-3.3-70b-versatile"), "invalid")
gemini_key = "present" if environment.get("GEMINI_API_KEY") else "absent"
groq_key = "present" if environment.get("GROQ_API_KEY") else "absent"
try:
    retention = int(environment.get("SECVANTA_RETENTION_DAYS", "0"))
except (TypeError, ValueError):
    retention = -1
valid = password_ok and provider in {"gemini", "groq"} and retention >= 0
valid = valid and gemini_model != "invalid" and groq_model != "invalid"
print("\t".join((demo_mode, "yes" if password_ok else "no", provider,
                 gemini_model, groq_model, gemini_key, groq_key,
                 str(retention), "yes" if valid else "no")))
'
)"; then
  die "Could not safely resolve Compose settings. Check .env and docker-compose.yml."
fi

IFS=$'\t' read -r DEMO_MODE PASSWORD_OK AI_PROVIDER GEMINI_MODEL GROQ_MODEL \
  GEMINI_KEY GROQ_KEY RETENTION_DAYS CONFIG_VALID <<<"$CONFIG_SUMMARY"
[[ "$CONFIG_VALID" == yes ]] || die "Compose settings need a valid provider, non-negative retention, and a password of at least 12 characters."

printf 'Resolved demo settings (secret values are never displayed):\n'
printf '  Demo baseline seeding: %s\n' "$([[ "$DEMO_MODE" == yes ]] && printf enabled || printf disabled)"
printf '  AI provider: %s\n' "$AI_PROVIDER"
printf '  Gemini model/key: %s / %s\n' "$GEMINI_MODEL" "$GEMINI_KEY"
printf '  Groq model/key: %s / %s\n' "$GROQ_MODEL" "$GROQ_KEY"
printf '  Retention: %s days\n' "$RETENTION_DAYS"
printf '\n'
printf 'WARNING: this removes the sentinel-data and sentinel-live-logs volumes,\n'
printf 'including persisted SQLite data and live log files. This cannot be undone.\n'
read -r -p "Type RESET to continue: " confirmation || die "Reset confirmation was not provided."
[[ "$confirmation" == RESET ]] || die "Reset cancelled; no volumes were removed."

docker compose down -v
docker compose up --build -d

health_url="http://127.0.0.1:8000/api/health"
healthy=no
for ((attempt = 1; attempt <= 60; attempt++)); do
  if curl --fail --silent --max-time 3 --output /dev/null "$health_url" >/dev/null 2>&1; then
    healthy=yes
    break
  fi
  sleep 2
done
[[ "$healthy" == yes ]] || die "The service did not become healthy within 120 seconds; inspect its logs locally."

if [[ "$DEMO_MODE" == yes ]]; then
  SEED_SCRIPT="$(cat <<'PY'
import base64
import json
import sys
import urllib.error
import urllib.request

from config import get_env

MAX_RESPONSE_BYTES = 65536

def auth_header():
    username = get_env("USERNAME", "admin")
    password = get_env("PASSWORD")
    if not username or not password or any(ord(char) < 32 for char in username + password):
        raise SystemExit("Application authentication is not configured.")
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return "Basic " + token

request = urllib.request.Request(
    "http://127.0.0.1:8000/api/live/ml/seed-baseline",
    data=json.dumps({"source_ip": "192.0.2.100", "source": "apache_access"}).encode(),
    headers={"Authorization": auth_header(), "Content-Type": "application/json"},
    method="POST",
)
try:
    with urllib.request.urlopen(request, timeout=5) as response:
        content_length = response.headers.get("Content-Length")
        if content_length and int(content_length) > MAX_RESPONSE_BYTES:
            raise ValueError("oversized response")
        body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("oversized response")
        if content_length and len(body) != int(content_length):
            raise ValueError("truncated response")
        json.loads(body)
except urllib.error.HTTPError as error:
    raise SystemExit(f"Baseline seed failed (HTTP {error.code}); verify demo mode is enabled.") from None
except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError):
    raise SystemExit("Baseline seed failed; verify the service and authenticated API are available.") from None
print("Seeded the synthetic Apache baseline for 192.0.2.100.")
PY
)"
  docker compose exec -T sentinelai python -c "$SEED_SCRIPT"
else
  printf 'Demo baseline not seeded: SECVANTA_DEMO_MODE is not exactly 1.\n'
fi

STATUS_SCRIPT="$(cat <<'PY'
import base64
import json
import re
import sys
import urllib.error
import urllib.request

from config import get_env

MAX_RESPONSE_BYTES = 65536

def get_json(path):
    username = get_env("USERNAME", "admin")
    password = get_env("PASSWORD")
    if not username or not password or any(ord(char) < 32 for char in username + password):
        raise ValueError("authentication is unavailable")
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    request = urllib.request.Request(
        "http://127.0.0.1:8000" + path,
        headers={"Authorization": "Basic " + token},
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        content_length = response.headers.get("Content-Length")
        expected = int(content_length) if content_length else None
        if expected is not None and expected > MAX_RESPONSE_BYTES:
            raise ValueError("oversized response")
        body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("oversized response")
        if expected is not None and len(body) != expected:
            raise ValueError("truncated response")
    value = json.loads(body)
    if not isinstance(value, dict):
        raise ValueError("unexpected response")
    return value

def safe_label(value, fallback="unavailable"):
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", value) else fallback

try:
    ml = get_json("/api/live/ml/status")
    ai = get_json("/api/live/ai/status")
    live = get_json("/api/live/status")
except urllib.error.HTTPError as error:
    raise SystemExit(f"Could not read authenticated live status (HTTP {error.code}).") from None
except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError):
    raise SystemExit("Could not read authenticated live status; check the service locally.") from None

model = ml.get("model")
if model == "isolation_forest":
    model_label = "isolation_forest (IsolationForest)"
elif model == "mad_fallback":
    model_label = "mad_fallback (MAD fallback)"
else:
    model_label = "unavailable"
print("ML model: " + model_label)

provider = safe_label(ai.get("provider"))
provider_model = safe_label(ai.get("model"))
configured = ai.get("configured") is True
auto = "on" if ai.get("ai_auto") is True else "off"
key_state = "key present" if configured else "key absent; analyses use Rule-based fallback"
print(f"AI provider: {provider}; model: {provider_model}; {key_state}; automatic triage {auto}")

storage = live.get("storage")
if not isinstance(storage, dict):
    storage = {}
size = storage.get("database_size_bytes")
if not isinstance(size, int) or isinstance(size, bool) or size < 0:
    size = 0
days = storage.get("retention_days")
if not isinstance(days, int) or isinstance(days, bool) or days < 0:
    days = 0
print(f"Database size: {size} bytes")
print("Retention: " + (f"{days} days" if days else "Off"))
last_run = storage.get("last_run_at")
if not isinstance(last_run, str) or not re.fullmatch(r"[0-9T: .+-]{1,64}", last_run):
    last_run = "Never"
print("Last retention run: " + last_run)

counts = storage.get("row_counts")
if not isinstance(counts, dict):
    counts = {}
for table in ("logs", "alerts", "incidents", "live_ingestion_events", "analysis_batches", "ml_baseline_buckets"):
    count = counts.get(table, 0)
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        count = 0
    print(f"Rows {table}: {count}")
print("Webhook: Not configured (no webhook integration).")
PY
)"
docker compose exec -T sentinelai python -c "$STATUS_SCRIPT"

printf '\nDemo service is ready: http://127.0.0.1:8000\n'
printf 'Configure a relative log path in Live > Settings, then start monitoring.\n'
