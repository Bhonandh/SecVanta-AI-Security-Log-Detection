# Live monitoring end-to-end test

This checklist exercises the Docker deployment and dashboard against the named
`sentinel-live-logs` volume. Use a Bash terminal from the repository root.

## 1. Start Docker and authenticate

Create `.env` if needed, set a unique `SECVANTA_PASSWORD`, then start the app:

```bash
test -e .env || cp .env.example .env
${EDITOR:-vi} .env
docker compose up --build -d
docker compose ps
curl --fail http://127.0.0.1:8000/api/health
```

Expected: the `sentinelai` service is healthy and `/api/health` returns an
`ok` response. Set credentials in the shell for the commands below; curl will
not put the password into shell history:

```bash
export BASE_URL=http://127.0.0.1:8000
export SECVANTA_USERNAME=admin
read -r -s -p 'SECVANTA_PASSWORD: ' SECVANTA_PASSWORD
printf '\n'
export SECVANTA_PASSWORD
```

Use the configured username instead of `admin` if it differs.

## 2. Configure and start monitoring

Configure one auto-detected file, start monitoring, then open
`http://127.0.0.1:8000` and select **Live Monitoring**:

```bash
curl --fail --user "$SECVANTA_USERNAME:$SECVANTA_PASSWORD" \
  -X PUT "$BASE_URL/api/live/config" \
  -H 'Content-Type: application/json' \
  -d '{"files":[{"path":"phase2-e2e.log","source":"auto"}]}'
curl --fail --user "$SECVANTA_USERNAME:$SECVANTA_PASSWORD" \
  -X POST "$BASE_URL/api/live/start"
```

Expected: the API and dashboard show monitoring as running and
`phase2-e2e.log` as a watched file.

## 3. Confirm normal traffic creates no alert

The simulator must run **inside the container** so it writes into the mounted
named volume at `/app/live-logs`, the same directory the tailer watches:

```bash
docker compose exec -T sentinelai python tools/simulate_logs.py \
  --file phase2-e2e.log --scenario normal --rate 100 --count 10 --seed 42
curl --fail --user "$SECVANTA_USERNAME:$SECVANTA_PASSWORD" \
  "$BASE_URL/api/live/status"
```

Expected: after polling catches up, `lines_processed` is 10 higher than its
pre-scenario value, `alerts_created` has not increased, and no new finding
appears in the live feed or dashboard. The simulator command above is also the
Docker-volume invocation pattern for other scenarios; do not run it on the host
unless the host directory is actually the configured live-log directory.
The automated smoke runner can also be executed inside the container; it uses
the container's API credentials and live-log volume:

```bash
docker compose exec -T sentinelai python tools/live_smoke.py
```

Expected: it prints PASS summaries for benign traffic and the brute-force alert.

## 4. Confirm SSH brute-force detection without a refresh

The default SSH brute-force threshold is five. If
`SECVANTA_SSH_BRUTE_FORCE_THRESHOLD` is customized, use that value for
`--count`.

```bash
docker compose exec -T sentinelai python tools/simulate_logs.py \
  --file phase2-e2e.log --scenario ssh_bruteforce --rate 100 --count 5 --seed 42
```

Expected: within a few polling intervals, `brute_force` appears in the live
feed with an incident, and the dashboard updates without clicking Refresh.

## 5. Exercise each rotation-demo stage

Use a unique path because the demo intentionally refuses to overwrite its
rotation backups:

```bash
ROTATION_LOG="phase2-rotation-$(date +%s).log"
curl --fail --user "$SECVANTA_USERNAME:$SECVANTA_PASSWORD" \
  -X POST "$BASE_URL/api/live/stop"
curl --fail --user "$SECVANTA_USERNAME:$SECVANTA_PASSWORD" \
  -X PUT "$BASE_URL/api/live/config" \
  -H 'Content-Type: application/json' \
  -d "{\"files\":[{\"path\":\"$ROTATION_LOG\",\"source\":\"auto\"}]}"
curl --fail --user "$SECVANTA_USERNAME:$SECVANTA_PASSWORD" \
  -X POST "$BASE_URL/api/live/start"

for stage in 1 2 3 4 5; do
  docker compose exec -T sentinelai python tools/simulate_logs.py \
    --file "$ROTATION_LOG" --scenario rotation_demo \
    --rotation-step "$stage" --seed 42
  sleep 2
  curl --fail --user "$SECVANTA_USERNAME:$SECVANTA_PASSWORD" \
    "$BASE_URL/api/live/status"
done
```

Expected: stages 1–3 produce normal traffic and then one brute-force incident;
stage 4 reports rotation and drains the two marker lines from the renamed,
unlinked file; stage 5 reports truncation and a possible-gap event. The status
shows rotation/truncation counters and the ingestion event list. The demo's
rotation steps require Linux `renameat2` support.

## 6. Restart and verify retained offsets

Use a separate new file and configure it before starting this check. Record
the initial `lines_processed` value from `/api/live/status`, then run:

```bash
RESTART_LOG="phase2-restart-$(date +%s).log"
curl --fail --user "$SECVANTA_USERNAME:$SECVANTA_PASSWORD" \
  -X POST "$BASE_URL/api/live/stop"
curl --fail --user "$SECVANTA_USERNAME:$SECVANTA_PASSWORD" \
  -X PUT "$BASE_URL/api/live/config" \
  -H 'Content-Type: application/json' \
  -d "{\"files\":[{\"path\":\"$RESTART_LOG\",\"source\":\"auto\"}]}"
curl --fail --user "$SECVANTA_USERNAME:$SECVANTA_PASSWORD" \
  -X POST "$BASE_URL/api/live/start"
docker compose exec -T sentinelai python tools/simulate_logs.py \
  --file "$RESTART_LOG" --scenario normal --rate 100 --count 5 --seed 11
sleep 2
docker compose restart sentinelai
```

Wait for the health check, confirm the dashboard/API reports monitoring running
again, and append five more lines:

```bash
until curl --fail --silent "$BASE_URL/api/health" >/dev/null; do sleep 1; done
docker compose exec -T sentinelai python tools/simulate_logs.py \
  --file "$RESTART_LOG" --scenario normal --rate 100 --count 5 --seed 29
sleep 2
curl --fail --user "$SECVANTA_USERNAME:$SECVANTA_PASSWORD" \
  "$BASE_URL/api/live/status"
docker compose exec -T -e RESTART_LOG="$RESTART_LOG" sentinelai python -c \
  'import os,sqlite3; db=sqlite3.connect(os.environ["SECVANTA_SQLITE_FILE"]); print(db.execute("SELECT COUNT(*), COUNT(DISTINCT ae.log_id) FROM live_lines ll JOIN analysis_events ae ON ae.batch_id=ll.batch_id AND ae.line_number=ll.line_number WHERE ll.path=?", (os.environ["RESTART_LOG"],)).fetchone())'
```

Expected: `lines_processed` has advanced by ten from the recorded baseline,
and the SQL query prints `(10, 10)`—ten source lines linked to ten distinct
stored events, with no replayed duplicates or skipped lines.

## 7. Run manual analysis while live monitoring continues

With the restart test's monitor still running, submit a manual SSH analysis:

```bash
curl --fail --user "$SECVANTA_USERNAME:$SECVANTA_PASSWORD" \
  -X POST "$BASE_URL/api/analysis?source=ssh" \
  -H 'Content-Type: application/json' \
  -d '{"text":"Dec 10 00:00:00 host sshd[9001]: Failed password for admin from 192.0.2.88 port 40001 ssh2\nDec 10 00:00:01 host sshd[9002]: Failed password for admin from 192.0.2.88 port 40002 ssh2\nDec 10 00:00:02 host sshd[9003]: Failed password for admin from 192.0.2.88 port 40003 ssh2\nDec 10 00:00:03 host sshd[9004]: Failed password for admin from 192.0.2.88 port 40004 ssh2\nDec 10 00:00:04 host sshd[9005]: Failed password for admin from 192.0.2.88 port 40005 ssh2"}'
curl --fail --user "$SECVANTA_USERNAME:$SECVANTA_PASSWORD" \
  "$BASE_URL/api/live/status"
```

Expected: the manual request returns HTTP 201 with a `batch_id` and its own
analysis result; live monitoring remains running and continues to process the
watched file.
