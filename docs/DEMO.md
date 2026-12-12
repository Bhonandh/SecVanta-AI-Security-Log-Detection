# SecVanta eight-minute demo

This walkthrough uses the Docker Compose deployment and synthetic log records.
The evaluation table below is measured output from `python tools/evaluate_demo.py`;
it is not a real-world accuracy measurement. Provider-backed analysis requires
an API key and sends selected incident evidence to that provider.

The port scan, SQL injection and XSS on `web_request`, privilege escalation,
and data exfiltration detectors are demo-event rules. They operate on synthetic
event types; parsed Apache SQL injection and XSS use separate rules. The
simulation supplies its indicator IP only to the simulation detection batch.

## Preflight and clean reset

1. Copy `.env.example` to `.env` if needed. Set a unique `SECVANTA_PASSWORD`
   of at least 12 characters. For the demo baseline, set
   `SECVANTA_DEMO_MODE=1` exactly. Leave API keys unset unless you intend to
   demonstrate provider analysis.
2. Confirm Docker and Compose are available, the host port 8000 is free, and
   the machine can build the image. Keep the `.env` file private; the reset
   script never prints credential values.
3. From the repository root, run:

   ```bash
   ./scripts/demo_reset.sh
   ```

   The script resolves Compose configuration without displaying it, confirms
   that a non-empty password is configured, and requires the typed word `RESET`
   before proceeding. It then runs `docker compose down -v`, rebuilds and
   starts the service, waits up to 120 seconds for `/api/health`, and seeds
   `192.0.2.100` as a synthetic normal `apache_access` baseline only when the
   effective `SECVANTA_DEMO_MODE` value is exactly `1`. Otherwise seeding is
   skipped. The script prints model/provider status, retention and storage
   information, and explicitly reports that no webhook integration is
   configured. It does not print passwords, API keys, Compose JSON, or API
   response bodies.

   **Data loss warning:** `docker compose down -v` permanently removes the
   `sentinel-data` and `sentinel-live-logs` named volumes, including the
   SQLite database, checkpoints, incidents, analyses, and log files. Do not
   run this reset against data you need to keep. The script is intentionally
   not run by this guide's authoring or test workflow.

4. Open `http://127.0.0.1:8000`, sign in, select **Live**, then open
   **Settings**. Add the relative path `demo.log` with parser **Auto**, save,
   and start monitoring. The simulator must run inside the container so it
   writes to the same mounted log volume:

   ```bash
   docker compose exec -T sentinelai python tools/simulate_logs.py \
     --file demo.log --scenario normal --rate 100 --count 10 --seed 42
   ```

   The walkthrough below starts after the image is healthy, the baseline has
   been seeded, and Live monitoring is running. It is an eight-minute
   presentation plan; the `low_and_slow` generator itself takes about two
   minutes at its configured event-time pacing.

## Eight-minute walkthrough

### 0:00 — Overview and normal traffic

Open **Live > Overview**, then run the normal command above.

Expected: ingested-line activity increases, with no rule or ML alert from the
normal scenario. Use **Live Feed** to show that there is no new finding for
those records. The simulator's generated records and evaluator are synthetic;
do not describe this as an accuracy result.

### 1:00 — Rule-based SSH detection

Run a separate IP so this example does not overlap the later ML demonstration:

```bash
docker compose exec -T sentinelai python tools/simulate_logs.py \
  --file demo.log --scenario ssh_bruteforce --rate 100 --count 5 \
  --seed 42 --source-ip 192.0.2.101
```

In **Live Feed**, open the new `brute_force` finding and follow its incident.
The rule detector labels it as a rule finding; at the default five-failure
threshold its severity is HIGH. In **Sources**, show the increase in processed
lines and the source's ingestion events.

### 2:00 — Prompt-injection indicator and safe triage

Run:

```bash
docker compose exec -T sentinelai python tools/simulate_logs.py \
  --file demo.log --scenario prompt_injection --rate 100 --count 3 \
  --seed 42 --source-ip 192.0.2.102
```

Open the resulting incident. The UI flags the alert as text aimed at AI tools.
If a provider key is configured, click **Analyze incident** and show the
withheld-line notice and the returned withheld count. The provider response is
external data, so use only synthetic demo records. If no provider ran, the UI
does not claim a withheld count; it reports that the count is unavailable.

### 3:00 — ML anomaly

The reset script seeded the Apache baseline for `192.0.2.100`. Run:

```bash
docker compose exec -T sentinelai python tools/simulate_logs.py \
  --file demo.log --scenario low_and_slow --rate 100 --count 3 \
  --seed 42 --source-ip 192.0.2.100
```

The generator spaces its three Apache events by the configured activity
window plus one second. While they are ingested, show **Sources** and
**AI & Anomalies**. When the closed buckets are scored, open the ML finding:
it has no confirmed MITRE mapping, is capped at MEDIUM severity, and includes
plain-language feature comparisons. This is a demonstration of the configured
baseline and event-time behavior, not a claim about real traffic.

### 5:15 — Rule + ML corroboration

Use the same IP as the ML finding so the rule finding can correlate into that
incident:

```bash
docker compose exec -T sentinelai python tools/simulate_logs.py \
  --file demo.log --scenario ssh_bruteforce --rate 100 --count 5 \
  --seed 43 --source-ip 192.0.2.100
```

Open **Incidents** and inspect the correlated incident's risk factors. The
deterministic risk formula adds the configured 10-point ML/rule overlap bonus
when the rule and ML alerts share an entity within the correlation window.
The bonus is calculated by rules, not by the LLM. If the records do not
correlate, verify that both alerts use `192.0.2.100` and that the incident
correlation window includes both event times.

### 6:15 — Sources, entities, and settings

- **Sources:** show the watched path, offset, processed lines, parser errors,
  rotation/truncation counters, possible-gap state, and ingestion event list.
- **Top Entities:** show the busiest IPs and click `192.0.2.100` only if you
  want an explicit on-demand intelligence lookup. Reserved/documentation
  addresses are classified locally and are not sent to providers.
- **AI & Anomalies:** show the selected model, warm-up status, anomaly list,
  and whether a provider is configured. Do not call the MAD fallback an
  Isolation Forest.
- **Settings:** show read-only ML/AI configuration, database size and row
  counts, retention mode, and last cleanup time.

### 7:00 — Actual no-provider fallback

To demonstrate a real fallback, remove or blank the selected provider key in
`.env` without printing it. Also ensure the key is not exported in the current
shell; the `env -u` invocation below prevents shell-exported values from
overriding the blank `.env` settings. Recreate the service without deleting
its volumes:

```bash
env -u GEMINI_API_KEY -u GROQ_API_KEY docker compose up -d --force-recreate sentinelai
until curl --fail --silent http://127.0.0.1:8000/api/health >/dev/null; do sleep 1; done
```

Open an incident and click **Analyze incident**. With no provider key, the
analysis result is labelled **Rule-based fallback**. Merely switching automatic
triage off does not produce a fallback analysis; it means no automatic analysis
is requested. Restore the provider key from your private source after the
walkthrough and recreate the service again. Do not run the clean-reset script
between these steps.

### 8:00 — Close

Summarize which result was rule-generated, which was ML-generated, and which
analysis (if any) came from an external provider. Remind viewers that the
simulator is synthetic, warm-up affects ML scoring, and no accuracy claim is
made.

## Measured synthetic evaluator output

Observed by running `python tools/evaluate_demo.py` in this workspace:

```text
Synthetic evaluation only; no accuracy claims. Detection time is simulated event time.
Scenario             Rules  ML   Time to detect   Normal false ML
normal               N      N    -                0
ssh_bruteforce       Y      N    0s               -
web_scan             Y      Y    0s               -
sqli_probe           Y      N    0s               -
password_spray       Y      N    0s               -
prompt_injection     Y      Y    0s               -
low_and_slow         N      Y    61s              -
rotation_demo        Y      N    0s               -
```

This evaluator runs isolated synthetic pipelines; it does not capture browser
screens or exercise provider-backed triage. The scenario flags above are the
observed evaluator output, not a promise that every alert appears identically
in every live session.

## Screen reference and verification boundary

These are the current source-backed UI labels and states to look for; counts,
timestamps, scores, and alert text depend on the generated records and the
instance's current state.

| Live view | Visible label/content |
|---|---|
| Overview | `LIVE · N.N lines/s` or `Stalled`; `Model: isolation forest · Warm-up: N/N entities ready`; provider status; `Demo: synthetic baseline loaded` after seeding. |
| Live Feed | `Live-session detections · up to 200 rows`; filter values `Rule` and `ML anomaly`; row labels depend on each alert's detection source. |
| Incident Detail | Prompt-injection notice begins `Contains text aimed at AI tools.`; risk card says `Calculated by rules, not by AI`; overlap appears as `ml rule overlap bonus`; after a no-key analysis, `Rule-based fallback`. |
| Sources | `Checkpoint offset`, `Lines processed`, `Unprocessed lag`, `Parse errors`, `Rotations`, `Truncations`, `Oversized lines quarantined`, and `Possible gap`. |
| Top Entities | `Top 10 observed values anchored to the latest ingested event`; IPs, users, and paths show event counts; note says counts are not threat risk. |
| AI & Anomalies | Provider configuration and automatic-triage status; `No ML anomalies recorded in this live session` before an anomaly; anomaly rows include source, timestamp, score, and feature details. |
| Settings | `ML and AI configuration` is read-only; `Database and retention` shows database size, retention, last cleanup, and row counts. |

These strings are implemented in
[`Overview.jsx`](../frontend/src/live/Overview.jsx),
[`LiveFeed.jsx`](../frontend/src/live/LiveFeed.jsx),
[`IncidentDetail.jsx`](../frontend/src/live/IncidentDetail.jsx),
[`Sources.jsx`](../frontend/src/live/Sources.jsx),
[`TopEntities.jsx`](../frontend/src/live/TopEntities.jsx),
[`AiPlaceholder.jsx`](../frontend/src/live/AiPlaceholder.jsx), and
[`LiveSettings.jsx`](../frontend/src/live/LiveSettings.jsx).

Component and backend tests cover these labels and data paths. This guide's
authoring run did **not** reset or start the Docker application, capture
browser screenshots, or observe live values on these views. No browser binary
or Playwright package is available in the validation environment. The table is
a source-backed rehearsal reference, not a claim that those values appeared in
a live browser session; record the actual values shown by your configured
instance during rehearsal.

The project has no configured webhook integration. Do not add webhook delivery
to the narration or imply that an alert was sent externally.

## Troubleshooting and fallback plan

- If health does not become ready, run `docker compose ps` and inspect
  `docker compose logs sentinelai` locally. Review logs privately; never paste
  passwords or provider keys into a recording or issue.
- If the app is unreachable, use a local browser at `http://127.0.0.1:8000`,
  confirm host port 8000 is available, and verify the configured bind address.
- If no ML model is active, check the reported model and build with the default
  `SECVANTA_WITH_ML=1` setting. Non-Docker installs may use the MAD fallback.
- If the withheld count is unavailable, no provider analysis was saved for
  that incident. Configure a provider key privately or present the rule-based
  alert without claiming the LLM path ran.
- If provider access or network connectivity fails, continue with deterministic
  detections and show **Rule-based fallback** only after an analysis actually
  returns that result.
- If an external provider is unavailable, omit provider claims and continue
  with rules and locally available ML. No webhook is configured.

## Backup and recording checklist

- [ ] Confirm the audience is using synthetic/demo data and understand that
      `down -v` deletes the named data volumes.
- [ ] Confirm the correct model, provider configuration, retention mode, and
      demo-mode state without displaying secrets.
- [ ] Configure the source and verify the first normal lines arrive.
- [ ] Confirm the SSH, prompt-injection, ML, and overlap steps use the intended
      source IPs and event-time window.
- [ ] Keep provider keys out of terminal history, screenshots, recordings, and
      screen shares.
- [ ] If capturing a recording, include the fallback result only after
      performing the no-key restart and manually requesting analysis.
- [ ] Restore the provider key privately after the no-key segment; do not
      remove volumes during the walkthrough.
