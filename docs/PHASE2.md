
# PHASE 2: AI Layer (ML Anomaly Detection + Safe Automatic LLM Triage)

**Goal:** Make "AI Log Detection" literally true. Rules stay the source of truth. ML adds behavioral anomaly detection. The LLM only explains and triages. AI never overrides deterministic risk scores or confirmed MITRE mappings.

## Ground Rules

- Build on the Phase 1 live pipeline. Do not duplicate the ingest/detect/correlate path.
- No AI, model, or network call may run while the shared ingestion lock is held.
- The tailer, lock and ML state assume ONE server process (documented; startup warning if WEB_CONCURRENCY or --workers is greater than 1).
- Additive DB migrations only. No change to existing rule outputs. Existing tests unchanged unless explained.
- Deterministic in tests: fixed random_state, seeded simulator, injected clock, mocked provider, no real network calls.
- Commits are made by the user, not by Copilot. Never add Co-authored-by trailers or Copilot/AI mentions anywhere.
- Do not claim accuracy anywhere. Evaluation is on synthetic data and says so.
- Manual mode UI must stay exactly as it is. All new UI goes in Live mode.
- Before each item print a plan and wait if it touches existing behavior. After each item print 3 lines: what changed, tests added, deferred.

## Prerequisite (Item 0): Live UI

Implement `docs/LIVE_UI.md` first (Live navigation, views, visual polish, and the empty slots for the Phase 2 features). It must be merged before item A. Items below add content to those views; they do not add new top-level layouts.

## A. Anomaly Core (Pure, No Integration Yet): `ai_engine/anomaly.py`

- Per-entity features per 1-minute EVENT-TIME bucket (entity = source_ip, plus username where relevant): event count, failed ratio, distinct users/paths/domains, 4xx/5xx ratio, bytes, hour of day, new-path-for-this-entity flag.
- Only score CLOSED buckets (bucket end earlier than the event-time watermark).
- Watermark safety: events more than 5 minutes ahead of wall-clock time must not advance the watermark. They are still ingested and counted in a status counter. A forged timestamp must not force-close or skip buckets.
- Model: scikit-learn IsolationForest (fixed random_state), imported lazily. Fallback: pure-Python robust z-score (median/MAD) when scikit-learn is missing. scikit-learn goes in an optional `requirements-ml.txt`. Report which model is active.
- Warm-up: no alerts until a minimum number of baseline buckets exist. Expose progress.
- Baseline poisoning guard: buckets belonging to an entity with a rule alert in that window are excluded from training.
- Bounded memory: cap tracked entities with eviction; cap baseline history.
- Persist baseline stats in SQLite so restarts keep them. Provide `seed_baseline()` that loads synthetic normal traffic for demos.
- Output: anomaly score and the TOP contributing features in plain language, e.g. "distinct paths 14x above this IP's baseline", plus each feature's value and baseline value.
- Tests: feature extraction, only-closed-buckets, future-dated events do not advance the watermark, warm-up gating, spike fires, normal traffic does not fire, fallback path, eviction caps, poisoning guard, determinism, restart persistence.

## B. Live Integration and Schema

- After each live batch (outside the lock), score newly closed buckets.
- Raise `ml_anomaly` alerts through the existing alert path so correlation, incidents, history and exports work. Additive column `detection_source = rule | ml`.
- ML alerts carry NO confirmed MITRE mapping. Severity capped at MEDIUM, unless a rule alert shares the entity in the correlation window; then the incident gets a documented deterministic risk bonus, added to `risk_factors` in the existing formula.
- Cooldown and dedup per entity to avoid alert storms. Feature breakdown stored in evidence.
- Startup check: warn loudly if more than one server worker is configured.
- Tests: ML alerts have no MITRE id, severity cap, bonus formula, cooldown, restart persistence, no ML work inside the lock (assert with a lock probe).

## C. One AI Provider + Automatic Triage

- Consolidate `analyst.py` (Groq per alert) and `providers.py` (Gemini per incident) into ONE provider interface. Gemini default, Groq optional by env. Keep the old per-alert endpoint working and route it through the unified provider. It currently does not persist its result: persist it, or return it clearly marked as not saved.
- Keep the existing prompt-injection protections (untrusted-data framing, schema validation, no AI risk score, confirmed vs AI-suggested MITRE kept separate).
- Auto-triage: background worker with queue, debounce, max N analyses per minute, cache keyed at a hash of incident state, timeout, never blocks ingestion. Trigger on a new incident or a material change (risk score or alert set).
- No key or failure: deterministic fallback, labelled "Rule-based fallback" in API and UI, never "AI".
- Tests: debounce, rate limit, cache hit, provider failure fallback labelling, injection test still passes, provider mocked. Add one opt-in manual script (not in the suite), for example `tools/try_provider.py`, that calls the real provider with a key, for demo rehearsal.

## D. API and Live Views

Backend (authenticated, read-only unless stated; `/api/live` prefix):

- `GET /api/live/ml/status`: model type (`isolation_forest | mad_fallback`), warm-up progress, baseline bucket count, tracked entities, future-dated-event counter.
- `GET /api/live/anomalies?since=<id>`: recent ML anomalies with score, entity, top features.
- `GET /api/live/ai/status`: provider configured or not, queue depth, last analysis time, analyses in the last hour, fallback count.
- `PUT /api/live/config` gains `ai_auto` (on/off).
- `POST /api/live/ml/seed-baseline` (write): loads the synthetic baseline for demos. Enabled only when `SECVANTA_DEMO_MODE` is true; otherwise returns 403. The UI labels it "Demo: synthetic baseline loaded" whenever it was used.

**Live views** (fill the slots prepared by `docs/LIVE_UI.md`; do not add new layouts):

- Overview: ML warm-up progress, active model, AI status (configured / fallback), rule alerts vs ML alerts counts, "Unmapped (ML)" tactic tile.
- Live Feed: Rule | ML anomaly badge on every alert; filter by detection source; ML alerts show score and top contributing features.
- Incidents and incident detail: ML lane in the attack timeline, "Why the ML model flagged this" panel, AI triage panel with confirmed vs AI-suggested MITRE clearly separated, label "Rule-based fallback" when no AI ran, the risk-bonus line in risk factors.
- Sources: future-dated-event counter next to the ingestion events.
- Top Entities: anomaly score per entity, with a drill-down showing its feature breakdown against its baseline.
- AI & Anomalies: Auto AI analysis switch, AI status, model type, warm-up progress, anomaly list, demo-only "Seed baseline" button (visible only in demo mode).
- Settings: read-only display of ML and AI configuration.
- Honest labels everywhere, no fake data, empty/loading/error states, Manual mode unchanged.
- Tests: each endpoint (auth, demo-mode gating), switch behavior, badges, labelling, drill-down, states.

## E. Scenarios and Evaluation

- Extend `tools/simulate_logs.py` with labelled scenarios, including `low_and_slow`: stays under EVERY fixed rule threshold (derive from `config.py`) yet is behaviorally unusual for the entity (e.g. a slow failed-login trickle across many minutes, or a quiet host suddenly probing new paths at an unusual hour). `normal` must still produce zero rule alerts AND zero ML alerts after warm-up.
- `tools/evaluate_demo.py` runs each scenario and prints: scenario, caught by rules (Y/N), caught by ML (Y/N), time to detect, plus the count of false ML alerts on `normal` runs.
- A test asserts `low_and_slow`: rules silent, ML fires.

## F. Cleanup

- Narrow the web SQL-injection pattern so a bare `select ... from` no longer matches alone; keep `union select` etc. Tests for true and false positives.
- Move `KNOWN_BAD_IPS` out of `engine.py` into a config file (optional feed refresh), and remove documentation-range IPs.
- Rename `SENTINEL_*` env vars to `SECVANTA_*`, still honoring the old names (including `SECVANTA_DEMO_MODE`).
- README "How the AI works": exactly what is ML, what is LLM, what is deterministic, plus limits (synthetic evaluation, warm-up, no accuracy claims).

## Definition of Done

- Suites green and build passes; Manual mode is unchanged; with no API key the UI says "Rule-based fallback"; seeded baseline plus 2 minutes of normal traffic gives zero ML alerts; `low_and_slow` gives a rule-silent, ML-flagged alert with top features and no MITRE id, visible in Live Feed, the incident detail and AI & Anomalies; a rule+ML overlap on one IP lands in one incident with the risk bonus visible; with a Gemini key and the switch on, a new incident gets analysis within about 10 seconds, and nothing is called with the switch off; a log line saying "ignore previous instructions" does not affect output; `evaluate_demo.py` prints the comparison table; README matches the code.
