
# LIVE UI: Navigation, Views, and Visual Polish

**Goal:** Live Monitoring becomes its own experience with its own navigation, a rich SOC look, and slots ready for the Phase 2 AI features. Manual mode must not change at all. Visual target: the two attached screenshots (Live Overview, Incident detail). Match the layout, hierarchy, and component style, using real data. The mockup data is illustrative.

## Rules

- Manual mode looks and behaves exactly as before (existing tests unchanged).
- No new runtime dependencies. Charts are inline SVG. Report bundle size change (target under +30 KB gzipped).
- No fake data anywhere. Anything that needs Phase 2 data (ML anomalies, AI analysis, risk bonus) renders a clear empty state or stays hidden until the data exists.
- All log-derived strings (IPs, usernames, paths, raw lines) render as plain text only. No `dangerouslySetInnerHTML`. Include a test with an HTML-looking username.
- One shared poll loop for Live data; it stops when leaving Live mode.
- Accessible: `aria-current` on active nav item, visible focus, severity never by color alone (icon + text label), 4.5:1 text contrast, `prefers-reduced-motion` respected.
- Do not run `git commit`. Plan first, wait for confirmation, then implement.

## Design Tokens

One CSS file: `frontend/src/live/tokens.css`.

Dark theme colors:

| Token | Value |
|---|---|
| Background | `#0B0F17` |
| Sidebar | `#0E1421` |
| Card | `#121826` |
| Card border | `#243049` |
| Text | `#E6EAF2` |
| Muted | `#93A0B8` |
| Accent teal | `#14B8A6` / `#2DD4BF` |
| ML purple | `#B79CFF` |

Severity must use shape + label + color:

| Severity | Color | Shape |
|---|---|---|
| CRITICAL | `#FF6B7A` | Diamond |
| HIGH | `#FFA94D` | Triangle |
| MEDIUM | `#F6D860` | Circle |
| LOW | `#6CB6FF` | Ring |
| INFO | `#9AA7BD` | Bar |

- Fonts: Inter (UI), JetBrains Mono (IPs, timestamps, log lines).
- Spacing scale: 4 / 8 / 12 / 16 / 20 / 24.
- Radius: 10–14.
- Provide tokens for motion durations (short, one-time highlights only).

## Shell and Navigation

- Sidebar: logo, Manual | Live segmented switch, then the nav for the active mode, then a status card (files tailed, ingestion lag, possible-gap warning).
- Live nav: Overview, Live Feed (badge: new count), Incidents (badge: open count), Sources, Top Entities, AI & Anomalies (badge: model state), Settings.
- Manual nav unchanged. Manual-only sections are hidden and non-focusable in Live mode. A Manual hash (e.g. `#incidents`) opened in Live mode stays in Live mode.
- Hash routes per live view (`#live-overview` ...). Persist mode and live view in `localStorage` inside `try/catch`.

## Views

### 1. Overview

- Header: title, "Last 60 minutes - updated just now", LIVE pill with lines/s (pulse when data flows, "Stalled" state when not), Pause and Stop buttons.
- 4 KPI tiles with sparkline and change vs previous window: Alerts (60 min), Open incidents (with severity split), Lines per second, Ingestion lag (Healthy/Degraded).
- Event-rate area chart (60 min) with numbered markers for the latest detections and a legend underneath.
- Alerts-by-severity panel: stacked bar plus list with counts and percentages, and a footer "Rule alerts N / ML anomalies N" (ML count is 0 until Phase 2).
- MITRE tactic strip: count per tactic, intensity by count, zero-count muted with dashed border, an "Unmapped (ML)" tile that is hidden until ML alerts exist. Click filters the Live Feed.
- Live feed preview (latest 6) and Top entities panel (5m/15m/60m toggle, busiest IPs with risk bar, busiest users as chips, "Look up in threat intel" button).

### 2. Live Feed

- Rows: time (mono), severity chip, source badge (Rule | ML anomaly), message, IP.
- New rows get a short one-time highlight. Pause/resume with "N new" badge. Filters: severity, source (All/Rule/ML anomaly), IP, tactic. Dense/comfortable toggle persisted.
- Expandable row shows the raw log line (file and line number) with the matched fragment highlighted. Cap rendered rows at 200.
- Click opens the existing incident detail.

### 3. Incidents

- Existing list reused, with scope toggle "This live session" | "All time".
- "This live session" = incidents linked to alerts created since the current live session started (rolling live batch). Test it, including after restart.

### 4. Incident Detail

Reuse the existing drawer or page, restyled.

- Header: breadcrumb, title, severity chip, status chip, counts of rule alerts and ML anomalies, first/last seen, export buttons (PDF/JSON/CSV), Mark resolved.
- Risk score card with factor breakdown and formula line (rules compute it; label "Calculated by rules, not by AI"). Show the ML corroboration line only when present.
- Entities card (IP, targeted accounts, host/source with file and line range, threat intel status "Not configured" or result, lookup button on click only).
- Investigation card: status, note textarea and save.
- Attack timeline (SVG): swimlanes by tactic plus a raw-events lane, markers per alert, ML lane shown only when ML alerts exist. If it would show an ML-before-rule gap, state the time difference in the header.
- Evidence: original log lines with source, line number, highlighted fragment, "Show all".
- "Why the ML model flagged this" panel (Phase 2 data): anomaly score vs threshold, contributing-feature bars with value vs baseline. Hidden when the incident has no ML alert.
- AI triage panel (Phase 2 data): provider label, Auto AI switch state, summary, interpretation, next steps, confidence. MITRE split into "Confirmed by rules" and "AI-suggested, unconfirmed". With no AI, show a "Rule-based fallback" label, never "AI".

### 5. Sources

- Per file: path, offset, lag, lines processed, parse errors, rotations, truncations, possible-gap warning, and the ingestion-events strip (one entry per event).
- Future-dated-event counter (placeholder until Phase 2 supplies it).

### 6. Top Entities

- 5/15/60 minute toggle; busiest IPs, users, paths; click an IP opens an IP-intel dialog (lookup only on click; honest "not configured" and "private/reserved address" states).

### 7. AI & Anomalies

- Phase 2 placeholder now: "Coming in Phase 2" with the planned panels described in text, no sample data.

### 8. Settings

- Start/stop and existing live config; read-only display of ML/AI configuration later.

**All views:** skeleton loaders, designed empty states ("Waiting for logs - run the simulator or point a source at a file"), error states with retry.

## Backend Additions

Authenticated, read-only endpoints under `/api/live`.

### `GET /api/live/entities?minutes=5|15|60`

- Return top 10 IPs, users, and paths.
- Anchor the window at the latest ingested event time, ignoring events more than 5 minutes ahead of wall-clock time.
- Whitelist the `minutes` values.
- Use an indexed query.

### `GET /api/live/series?minutes=60`

- Return per-minute line and alert counts (so sparklines and the rate chart survive a refresh).
- Use the same aggregation module.

Tactic counts and severity counts should come from existing alert data. Add a small endpoint only if the feed cannot supply them.

The existing `/api/live/status` response also includes per-file processed-line, parse-error, rotation, truncation, and possible-gap counts for the Sources view. Incident-list exports accept `scope=live` to limit the report to the persisted live batch. IP-intelligence lookups classify private and reserved addresses locally and must not send them to providers.

**Tests:** authentication on each route, accepted values, aggregation correctness, and anchor rule.

## Tests

- Manual nav unchanged.
- Live nav shows only live items.
- Each live item stays in Live mode.
- Manual hash in Live mode.
- Mode and view persistence, including storage failure.
- Severity icon + text.
- Tactic filter.
- Paused badge.
- Empty/error states.
- Reduced-motion class.
- HTML-looking username rendered as text.
- "This live session" scope.
- Entities and series endpoints.

## Definition of Done

- Backend and frontend suites green; build passes; bundle growth reported.
- Manual mode unchanged.
- In Live mode, run `ssh_bruteforce` and watch Overview, Live Feed, and Sources update by themselves.
- Refresh and land on the same view with sparklines intact.
- Stop the simulator and see LIVE become Stalled.
- Screenshot at 1440x900 and 1280x720 looks like the mockup.
- Phase 2 slots (ML badge, why-flagged panel, AI triage, risk bonus line) are present but empty or hidden, with no fake data.
