# Live monitoring

Live monitoring watches configured files and sends complete records through the same parsing, detection, and incident-correlation pipeline used for manual submissions. It stores file progress and source provenance in SQLite and maintains a rolling live analysis record rather than a separate history entry for every poll.

## Configure and run

Set `SECVANTA_LIVE_LOG_DIR` to an existing directory readable by the application, then restart it. Watched paths are relative to that directory. Traversal and symlinks are rejected. Only `ssh`, `apache`, and `auto` are accepted as source values. Stop monitoring before replacing its configuration.

Configure the authenticated live API with the chosen relative path, then start the monitor. For example, with the default local credentials:

```bash
mkdir -p logs
curl --user admin -X PUT http://127.0.0.1:8000/api/live/config \
  -H 'Content-Type: application/json' \
  -d '{"files":[{"path":"simulated.log","source":"auto"}]}'
curl --user admin -X POST http://127.0.0.1:8000/api/live/start
```

The dashboard's Live Monitoring view can also start and stop a configured monitor. Configuration persists in SQLite. A monitor that was running at shutdown resumes at startup; an explicit stop remains stopped. The API provides `GET /api/live/status`, `GET /api/live/feed?since=0`, and `POST /api/live/stop`. The feed returns an alert cursor (`next_id`); status includes the latest 50 ingestion events. Live configuration and status routes require authentication.

Only complete newline-terminated lines are processed. Missing files are watched for creation. The ingestion notice and status data report errors, lag, rotations, truncations, and possible gaps. Run one application worker: the ingestion lock, tailer, and anomaly-state coordination are process-local. Startup warns if `WEB_CONCURRENCY` or `--workers` requests more than one worker.

## Anomaly detection and automatic analysis

Live anomaly alerts are capped at MEDIUM, have no confirmed MITRE mapping, and use a five-minute per-IP cooldown. An incident receives one 10-point risk bonus when a rule and ML alert share an IP or username within the correlation window; the distinct-detection bonus also applies and total risk remains capped at 100.

The model warms up per source and IP using clean one-minute event-time buckets. Non-Docker installations can install `requirements-ml.txt` to enable IsolationForest; otherwise the robust median/MAD fallback is used. Late events remain in the log store but are not scored after their anomaly bucket closes; an ingestion notice records this. Rule evidence arriving later removes affected buckets from the baseline.

Automatic incident analysis is off by default. Enable it through the authenticated live configuration API with `PUT /api/live/config` and `{"ai_auto":true}`. When enabled with a provider key, incident details and sample evidence are sent to that provider. An in-flight request cannot be recalled by switching the setting off. Missing keys or provider failures produce a labelled rule-based fallback. The worker debounces for two seconds, limits analysis to six per minute, uses an eight-second socket timeout (not a total request deadline), and keeps at most 1,000 incidents queued.

The authenticated Live AI & Anomalies view displays persisted anomaly evidence and analysis status. Set `SECVANTA_DEMO_MODE=true` to enable synthetic baseline seeding, then select an IP and SSH or Apache source. Synthetic buckets are marked as demo data and can affect scoring for the selected entity. The future-event counter is global, not per file. The per-IP score comes from its latest closed live bucket, not a continuously updated risk score. Related endpoints include `GET /api/live/ml/status`, `GET /api/live/anomalies?since=<id>`, and `GET /api/live/ai/status`. AI totals include persisted manual and automatic analyses; fallback count is all-time. The authenticated `POST /api/live/ml/seed-baseline` accepts `source_ip` and `source` (`ssh_login` or `apache_access`) and is rejected unless demo mode is enabled.

## Generate local test data

Set the same directory for the simulator and application, then generate a small SSH test stream:

```bash
export SECVANTA_LIVE_LOG_DIR="$PWD/logs"
python tools/simulate_logs.py --file simulated.log --scenario ssh_bruteforce --rate 5 --count 10 --seed 42
```

Available scenarios include `normal`, `ssh_bruteforce`, `web_scan`, `sqli_probe`, `password_spray`, and `low_and_slow`; use `auto` for mixed SSH/Apache traffic. `--rate` is lines per second and `--count 0` runs until interrupted. The seed fixes random choices; timestamps use the current time. `normal` is intended to produce no alerts.

`low_and_slow` sends one successful Apache request from `192.0.2.100` per configured Apache activity window plus one second, even if a faster rate is requested. Its new paths and 2,048-byte responses are unusual relative to the synthetic one-request, 123-byte baseline. To see the ML finding, first seed an Apache baseline for that IP in demo mode and keep monitoring active until a later event closes the bucket. The scenario requires an Apache request threshold of at least two; incompatible settings are reported as errors. Use a dedicated test source because other traffic from the same IP can affect rules and the baseline.

Run `python tools/evaluate_demo.py` to evaluate all scenarios, or add `--scenario low_and_slow` to select one. The script uses temporary isolated storage, seeds evaluated entities, disables external lookups, and reports rule/ML findings, simulated event-time to first detection, and ML alerts on normal traffic. The normal scenario seeds each source/IP separately. This evaluation is synthetic and is not an accuracy measurement or claim.

The staged rotation simulator supports `--scenario rotation_demo --seed 42 --pause 2`; add `--rotation-step 1` through `5` for one stage. Poll between manually run stages and complete stages 1–3 within the configured SSH detection window. It creates `.1` and `.copy` files and refuses to overwrite them. It requires Linux `renameat2` support.

Docker Compose mounts the persistent `sentinel-live-logs` volume at `/app/live-logs`; the host's `SECVANTA_LIVE_LOG_DIR` value is not used inside the container. Configure `simulated.log` as above and generate inside the volume:

```bash
docker compose exec sentinelai python tools/simulate_logs.py \
  --file simulated.log --scenario ssh_bruteforce --rate 5 --count 10 --seed 42
```

## Rotation and reliability contract

Offsets, device/inode identities, and completed lines are checkpointed in the same SQLite transaction as detection. While running, the tailer keeps the old file open and drains renamed or unlinked files to EOF before switching. On startup it searches the allowlisted directory for the stored device/inode and resumes there if retained. If the old inode is missing, it starts the current file at zero and reports `possible_gap`.

Copytruncate is best effort: a smaller size or changed head hash causes a re-read from zero and a `possible_gap` event. An incomplete line left in a rotated file is also reported as a possible gap. Ambiguous changes are re-read where detectable and existing deduplication remains in effect. Truncation followed by regrowth to identical head bytes between polls is undetectable; unread data from an unlinked file cannot be recovered after restart.

Use create-based rotation with retained old files. Use a durable forwarder if guaranteed delivery is required. Oversized unterminated lines are reported as errors rather than silently discarded.
