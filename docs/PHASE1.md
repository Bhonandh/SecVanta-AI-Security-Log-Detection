# PHASE 1: Continuous log ingestion and mode switch

Goal: add continuous log tailing alongside existing paste/upload analysis.
No AI/ML is added in this phase; existing manual behavior remains unchanged.

## Requirements

- Reuse the parse, ingest, detection and correlation pipeline under the shared
  ingestion lock. Preserve validation, deduplication, fingerprints and cooldowns.
- Tail SSH, Apache and auto-identified files beneath `SECVANTA_LIVE_LOG_DIR`,
  rejecting traversal and symlinks. Persist offsets and inode identities in
  SQLite, buffer incomplete lines, bound batches, and keep one rolling live
  analysis record with per-line provenance.
- Provide the seeded, current-timestamp simulator scenarios `normal`,
  `ssh_bruteforce`, `web_scan`, `sqli_probe`, and `password_spray`. Normal
  traffic must produce zero alerts. The rotation demo supports individual
  steps and automatic stages with pauses.
- Protect live configuration, start, stop, status and polling-feed routes
  with existing authentication and origin checks.
- Add the persisted Manual Analysis / Live Monitoring switch, live status,
  feed, ingestion events, rotation/truncation counters and evidence provenance.
- Provide Docker volume configuration and document setup and reliability.

## Definition of done

Backend and frontend suites pass, and the frontend production build succeeds.
The SSH brute-force simulator produces an alert and incident in Live Monitoring
without a refresh click; manual analysis remains usable during live ingestion.
Live routes require authentication, and path traversal and symlink escapes
are rejected.

While running, the tailer drains open renamed or unlinked files before
switching. After restart it resumes a stored inode when that file is retained
under the allowlisted directory; if it is missing, monitoring restarts at
offset zero and reports a possible gap. Size decreases or changed head hashes
trigger a best-effort re-read and a possible-gap event. Truncation followed by
regrowth to identical head bytes between polls cannot be detected, and unread
unlinked files cannot be recovered after restart. Create-based rotation with
retention is recommended; guaranteed delivery requires a durable forwarder.
