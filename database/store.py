"""SQLite persistence and compatibility data-access functions for SecVanta."""
import calendar
import json
import os
import sqlite3
import time
import uuid
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from threading import Lock, RLock

from config import get_env, settings

DB_PATH = settings.sqlite_file
JSON_PATH = settings.data_file
_init_lock = RLock()
ai_provider_start_lock = Lock()
_initialized_paths = set()
_transaction = ContextVar('store_transaction', default=None)
_analysis_window = ContextVar('analysis_window', default=None)
_analysis_new_events = ContextVar('analysis_new_events', default=None)
_RETENTION_CHUNK_SIZE = 500
_RETENTION_BASELINE_KEEP = 20
_RETENTION_COUNT_TABLES = (
    'logs', 'alerts', 'incidents', 'analysis_batches', 'analysis_events',
    'analysis_lines', 'live_ingestion_events', 'ml_baseline_buckets',
    'ml_pending_events',
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, source_ip TEXT NOT NULL,
    event_type TEXT NOT NULL, username TEXT NOT NULL, status TEXT NOT NULL,
    raw_log TEXT NOT NULL DEFAULT '', hostname TEXT NOT NULL DEFAULT '',
    auth_method TEXT NOT NULL DEFAULT '', event_action TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '',
    status_code INTEGER, user_agent TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_logs_time ON logs(timestamp);
CREATE INDEX IF NOT EXISTS ix_logs_ip_time ON logs(source_ip, timestamp);
CREATE INDEX IF NOT EXISTS ix_logs_type_time ON logs(event_type, timestamp);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, alert_type TEXT NOT NULL,
    severity TEXT NOT NULL, source_ip TEXT NOT NULL, description TEXT NOT NULL,
    mitre_id TEXT NOT NULL DEFAULT '', mitre_technique TEXT NOT NULL DEFAULT '',
    tactic TEXT NOT NULL DEFAULT '', resolved INTEGER NOT NULL DEFAULT 0,
    evidence_json TEXT NOT NULL DEFAULT '[]', affected_ips_json TEXT NOT NULL DEFAULT '[]',
    affected_users_json TEXT NOT NULL DEFAULT '[]', affected_paths_json TEXT NOT NULL DEFAULT '[]',
    affected_hosts_json TEXT NOT NULL DEFAULT '[]', affected_domains_json TEXT NOT NULL DEFAULT '[]',
    confidence TEXT NOT NULL DEFAULT 'MEDIUM', remediation_json TEXT NOT NULL DEFAULT '[]',
    fingerprint TEXT NOT NULL DEFAULT '',
    detection_source TEXT NOT NULL DEFAULT 'rule' CHECK (detection_source IN ('rule','ml'))
);
CREATE INDEX IF NOT EXISTS ix_alerts_active ON alerts(resolved, severity, timestamp);
CREATE INDEX IF NOT EXISTS ix_alerts_time ON alerts(timestamp);
CREATE UNIQUE INDEX IF NOT EXISTS ux_alert_fingerprint ON alerts(fingerprint) WHERE fingerprint <> '';
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, status TEXT NOT NULL,
    severity TEXT NOT NULL, risk_score INTEGER NOT NULL, risk_factors_json TEXT NOT NULL,
    entities_json TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL, threat_intel_json TEXT NOT NULL DEFAULT '{}',
    mitre_json TEXT NOT NULL DEFAULT '[]', false_positive_reason TEXT NOT NULL DEFAULT '',
    severity_override INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_incidents_status_time ON incidents(status, updated_at);
CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    alert_id INTEGER NOT NULL UNIQUE REFERENCES alerts(id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, alert_id)
);
CREATE TABLE IF NOT EXISTS analysis_batches (
    id TEXT PRIMARY KEY, source TEXT NOT NULL, name TEXT NOT NULL,
    created_at TEXT NOT NULL, status TEXT NOT NULL, lines_read INTEGER NOT NULL,
    ingested INTEGER NOT NULL, duplicates INTEGER NOT NULL, ignored INTEGER NOT NULL,
    errors_json TEXT NOT NULL DEFAULT '[]', input_text TEXT NOT NULL DEFAULT '',
    source_counts_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS analysis_events (
    batch_id TEXT NOT NULL REFERENCES analysis_batches(id) ON DELETE CASCADE,
    log_id INTEGER NOT NULL REFERENCES logs(id), inserted INTEGER NOT NULL,
    line_number INTEGER, source TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (batch_id, log_id)
);
CREATE TABLE IF NOT EXISTS analysis_lines (
    batch_id TEXT NOT NULL REFERENCES analysis_batches(id) ON DELETE CASCADE,
    line_number INTEGER NOT NULL, source TEXT, status TEXT NOT NULL,
    raw_line TEXT NOT NULL, log_id INTEGER REFERENCES logs(id),
    error TEXT, PRIMARY KEY (batch_id, line_number)
);
CREATE TABLE IF NOT EXISTS analysis_alerts (
    batch_id TEXT NOT NULL REFERENCES analysis_batches(id) ON DELETE CASCADE,
    alert_id INTEGER NOT NULL REFERENCES alerts(id),
    PRIMARY KEY (batch_id, alert_id)
);
CREATE TABLE IF NOT EXISTS live_session (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    batch_id TEXT REFERENCES analysis_batches(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS live_configuration (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    files_json TEXT NOT NULL DEFAULT '[]', running INTEGER NOT NULL DEFAULT 0,
    ai_auto INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS live_offsets (
    path TEXT PRIMARY KEY, inode INTEGER NOT NULL, device INTEGER NOT NULL,
    offset INTEGER NOT NULL, line_number INTEGER NOT NULL,
    head_size INTEGER NOT NULL DEFAULT 0, head_hash TEXT NOT NULL DEFAULT '',
    discarding_line INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS live_ingestion_events (
    id INTEGER PRIMARY KEY, path TEXT NOT NULL, kind TEXT NOT NULL,
    detail TEXT NOT NULL, lines_drained INTEGER NOT NULL DEFAULT 0,
    possible_gap INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS live_lines (
    batch_id TEXT NOT NULL REFERENCES analysis_batches(id) ON DELETE CASCADE,
    line_number INTEGER NOT NULL, path TEXT NOT NULL, file_line_number INTEGER NOT NULL,
    PRIMARY KEY (batch_id, line_number)
);
CREATE TABLE IF NOT EXISTS incident_notes (
    id INTEGER PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    author TEXT NOT NULL, note TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incident_history (
    id INTEGER PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    action TEXT NOT NULL, actor TEXT NOT NULL, old_value TEXT NOT NULL DEFAULT '',
    new_value TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_analyses (
    id INTEGER PRIMARY KEY, incident_id TEXT REFERENCES incidents(id) ON DELETE CASCADE,
    alert_id INTEGER REFERENCES alerts(id) ON DELETE CASCADE,
    provider TEXT NOT NULL, result_json TEXT NOT NULL, created_at TEXT NOT NULL,
    state_hash TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS ai_triage_jobs (
    incident_id TEXT PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE,
    state_hash TEXT NOT NULL, scheduled_at REAL NOT NULL, revision INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS ai_triage_cache (
    cache_key TEXT PRIMARY KEY, result_json TEXT NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_triage_attempts (id INTEGER PRIMARY KEY, attempted_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id INTEGER PRIMARY KEY,
    incident_id TEXT,
    severity TEXT,
    is_test INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    status_code INTEGER,
    error_class TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_webhook_delivery_dedupe
    ON webhook_deliveries(incident_id, severity)
    WHERE is_test=0 AND incident_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_webhook_delivery_status
    ON webhook_deliveries(updated_at, id);
CREATE TABLE IF NOT EXISTS intel (
    id INTEGER PRIMARY KEY, ip_address TEXT NOT NULL UNIQUE,
    is_malicious INTEGER, reputation_score INTEGER,
    country TEXT NOT NULL, source TEXT NOT NULL, last_checked TEXT NOT NULL,
    provenance_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS intel_cache (
    ip_address TEXT PRIMARY KEY, fetched_at TEXT NOT NULL,
    result_json TEXT NOT NULL, provenance_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ml_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    watermark INTEGER, future_events INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ml_entities (
    source TEXT NOT NULL, source_ip TEXT NOT NULL, last_bucket INTEGER NOT NULL,
    paths_json TEXT NOT NULL DEFAULT '[]', PRIMARY KEY (source, source_ip)
);
CREATE TABLE IF NOT EXISTS ml_entity_scores (
    source TEXT NOT NULL, source_ip TEXT NOT NULL, bucket_start TEXT NOT NULL,
    score REAL, top_features_json TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (source, source_ip),
    FOREIGN KEY (source, source_ip) REFERENCES ml_entities(source, source_ip) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS ml_baseline_buckets (
    source TEXT NOT NULL, source_ip TEXT NOT NULL, bucket_start INTEGER NOT NULL,
    features_json TEXT NOT NULL, synthetic INTEGER NOT NULL DEFAULT 0, paths_json TEXT,
    PRIMARY KEY (source, source_ip, bucket_start),
    FOREIGN KEY (source, source_ip) REFERENCES ml_entities(source, source_ip) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS ml_pending_events (
    id INTEGER PRIMARY KEY, source TEXT NOT NULL, source_ip TEXT NOT NULL,
    timestamp INTEGER NOT NULL, bucket_start INTEGER NOT NULL, event_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ml_pending_bucket ON ml_pending_events(bucket_start, source, source_ip);
CREATE INDEX IF NOT EXISTS ix_ml_pending_time ON ml_pending_events(timestamp);
CREATE TABLE IF NOT EXISTS ml_rule_windows (
    source_ip TEXT NOT NULL, start INTEGER NOT NULL, end INTEGER NOT NULL,
    PRIMARY KEY (source_ip, start, end)
);
CREATE TABLE IF NOT EXISTS ml_live_jobs (
    id INTEGER PRIMARY KEY, batch_id TEXT NOT NULL,
    events_json TEXT NOT NULL, windows_json TEXT NOT NULL, path TEXT NOT NULL
);
"""


def _json(value, fallback):
    try:
        return json.loads(value) if value is not None else fallback
    except (TypeError, json.JSONDecodeError):
        return fallback


def now_ts():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def _timestamp_epoch(timestamp):
    return calendar.timegm(time.strptime(timestamp, '%Y-%m-%d %H:%M:%S'))


def _initialize(conn, db_path):
    with _init_lock:
        if db_path in _initialized_paths:
            return
        conn.executescript(_SCHEMA)
        live_columns = {row['name'] for row in conn.execute('PRAGMA table_info(live_offsets)')}
        if 'head_size' not in live_columns:
            conn.execute('ALTER TABLE live_offsets ADD COLUMN head_size INTEGER NOT NULL DEFAULT 0')
        if 'head_hash' not in live_columns:
            conn.execute("ALTER TABLE live_offsets ADD COLUMN head_hash TEXT NOT NULL DEFAULT ''")
        if 'discarding_line' not in live_columns:
            conn.execute('ALTER TABLE live_offsets ADD COLUMN discarding_line INTEGER NOT NULL DEFAULT 0')
        live_config_columns = {row['name'] for row in conn.execute('PRAGMA table_info(live_configuration)')}
        if 'ai_auto' not in live_config_columns:
            conn.execute('ALTER TABLE live_configuration ADD COLUMN ai_auto INTEGER NOT NULL DEFAULT 0')
        analysis_columns = {row['name'] for row in conn.execute('PRAGMA table_info(ai_analyses)')}
        if 'state_hash' not in analysis_columns:
            conn.execute("ALTER TABLE ai_analyses ADD COLUMN state_hash TEXT NOT NULL DEFAULT ''")
        incident_columns = {row['name'] for row in conn.execute('PRAGMA table_info(incidents)')}
        if 'severity_override' not in incident_columns:
            conn.execute('ALTER TABLE incidents ADD COLUMN severity_override INTEGER NOT NULL DEFAULT 0')
        alert_columns = {row['name'] for row in conn.execute('PRAGMA table_info(alerts)')}
        if 'affected_hosts_json' not in alert_columns:
            conn.execute("ALTER TABLE alerts ADD COLUMN affected_hosts_json TEXT NOT NULL DEFAULT '[]'")
        if 'affected_domains_json' not in alert_columns:
            conn.execute("ALTER TABLE alerts ADD COLUMN affected_domains_json TEXT NOT NULL DEFAULT '[]'")
        if 'event_timestamp' not in alert_columns:
            conn.execute('ALTER TABLE alerts ADD COLUMN event_timestamp TEXT')
        if 'detection_source' not in alert_columns:
            conn.execute("ALTER TABLE alerts ADD COLUMN detection_source TEXT NOT NULL DEFAULT 'rule' CHECK (detection_source IN ('rule','ml'))")
        if 'rule_origin' not in alert_columns:
            conn.execute("ALTER TABLE alerts ADD COLUMN rule_origin TEXT DEFAULT 'builtin'")
        if 'external_rule_id' not in alert_columns:
            conn.execute("ALTER TABLE alerts ADD COLUMN external_rule_id TEXT")
        if 'external_rule_tags' not in alert_columns:
            conn.execute("ALTER TABLE alerts ADD COLUMN external_rule_tags TEXT")
        conn.execute('CREATE INDEX IF NOT EXISTS ix_alerts_event_time ON alerts(event_timestamp)')
        ml_columns = {row['name'] for row in conn.execute('PRAGMA table_info(ml_baseline_buckets)')}
        if 'paths_json' not in ml_columns:
            conn.execute('ALTER TABLE ml_baseline_buckets ADD COLUMN paths_json TEXT')
        log_columns = {row['name'] for row in conn.execute('PRAGMA table_info(logs)')}
        if 'structured_data_json' not in log_columns:
            conn.execute("ALTER TABLE logs ADD COLUMN structured_data_json TEXT NOT NULL DEFAULT ''")
        if 'origin_batch_id' not in log_columns:
            conn.execute('ALTER TABLE logs ADD COLUMN origin_batch_id TEXT')
            conn.execute("""UPDATE logs SET origin_batch_id=(
                SELECT batch_id FROM analysis_events
                WHERE log_id=logs.id AND inserted=1 LIMIT 1)""")
        batch_alert_columns = {row['name'] for row in conn.execute('PRAGMA table_info(analysis_alerts)')}
        batch_columns = {row['name'] for row in conn.execute('PRAGMA table_info(analysis_batches)')}
        if 'input_text' not in batch_columns:
            conn.execute("ALTER TABLE analysis_batches ADD COLUMN input_text TEXT NOT NULL DEFAULT ''")
        if 'source_counts_json' not in batch_columns:
            conn.execute("ALTER TABLE analysis_batches ADD COLUMN source_counts_json TEXT NOT NULL DEFAULT '{}'")
        analysis_event_columns = {row['name'] for row in conn.execute('PRAGMA table_info(analysis_events)')}
        if 'line_number' not in analysis_event_columns:
            conn.execute('ALTER TABLE analysis_events ADD COLUMN line_number INTEGER')
        if 'source' not in analysis_event_columns:
            conn.execute("ALTER TABLE analysis_events ADD COLUMN source TEXT NOT NULL DEFAULT ''")
        analysis_line_columns = {row['name'] for row in conn.execute('PRAGMA table_info(analysis_lines)')}
        if 'format' not in analysis_line_columns:
            conn.execute("ALTER TABLE analysis_lines ADD COLUMN format TEXT NOT NULL DEFAULT ''")
        if 'incident_relation' not in batch_alert_columns:
            conn.execute("ALTER TABLE analysis_alerts ADD COLUMN incident_relation TEXT NOT NULL DEFAULT ''")
        if 'incident_snapshot_json' not in batch_alert_columns:
            conn.execute('ALTER TABLE analysis_alerts ADD COLUMN incident_snapshot_json TEXT')
        marker = conn.execute("SELECT value FROM meta WHERE key='legacy_json_import'").fetchone()
        if not marker:
            legacy_path = JSON_PATH
            if legacy_path and os.path.isfile(legacy_path):
                try:
                    with open(legacy_path, 'r', encoding='utf-8') as source:
                        data = json.load(source)
                    if not isinstance(data, dict):
                        raise ValueError('Legacy JSON root must be an object')
                    _import_legacy(conn, data)
                    conn.execute("INSERT INTO meta(key,value) VALUES('legacy_json_import','complete')")
                except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as exc:
                    conn.rollback()
                    print(f"[database] Legacy JSON import deferred: {exc}")
            else:
                conn.execute("INSERT INTO meta(key,value) VALUES('legacy_json_import','no-file')")
        conn.commit()
        _initialized_paths.add(db_path)


def _import_legacy(conn, data):
    """Import existing JSON rows transactionally; leave the source file untouched."""
    for row in data.get('logs', []):
        conn.execute("""INSERT OR IGNORE INTO logs
            (id,timestamp,source_ip,event_type,username,status,raw_log,hostname,auth_method,event_action,method,path,status_code,user_agent)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
            row.get('id'), row.get('timestamp') or now_ts(), row.get('source_ip', '0.0.0.0'),
            row.get('event_type', 'unknown'), row.get('username', '-'), row.get('status', 'unknown'),
            row.get('raw_log', ''), row.get('hostname', ''), row.get('auth_method', ''),
            row.get('event_action', ''), row.get('method', ''), row.get('path', ''),
            row.get('status_code'), row.get('user_agent', ''),
        ))
    for row in data.get('alerts', []):
        conn.execute("""INSERT OR IGNORE INTO alerts
            (id,timestamp,alert_type,severity,source_ip,description,mitre_id,mitre_technique,tactic,resolved,
             evidence_json,affected_ips_json,affected_users_json,affected_paths_json,confidence,remediation_json,fingerprint)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
            row.get('id'), row.get('timestamp') or now_ts(), row.get('alert_type', 'unknown'),
            row.get('severity', 'LOW'), row.get('source_ip', ''), row.get('description', ''),
            row.get('mitre_id', ''), row.get('mitre_technique', ''), row.get('tactic', ''),
            int(bool(row.get('resolved', False))), json.dumps(row.get('evidence', [])),
            json.dumps(row.get('affected_ips', [])), json.dumps(row.get('affected_users', [])),
            json.dumps(row.get('affected_paths', [])), row.get('confidence', 'MEDIUM'),
            json.dumps(row.get('remediation', [])), row.get('fingerprint', ''),
        ))
    for row in data.get('intel', []):
        conn.execute("""INSERT OR IGNORE INTO intel
            (id,ip_address,is_malicious,reputation_score,country,source,last_checked,provenance_json)
            VALUES(?,?,?,?,?,?,?,?)""", (
            row.get('id'), row.get('ip_address', ''), int(bool(row.get('is_malicious'))),
            int(row.get('reputation_score', 0) or 0), row.get('country', 'Unknown'),
            row.get('source', 'legacy-json'), row.get('last_checked') or now_ts(),
            json.dumps(row.get('provenance', {})),
        ))


@contextmanager
def _db():
    existing = _transaction.get()
    if existing is not None:
        yield existing
        return
    path = os.path.abspath(DB_PATH)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys=ON')
    conn.execute('PRAGMA busy_timeout=15000')
    conn.execute('PRAGMA journal_mode=WAL')
    _initialize(conn, path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@contextmanager
def atomic():
    """Run nested store operations in one SQLite write transaction."""
    with _db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        token = _transaction.set(conn)
        try:
            yield
        finally:
            _transaction.reset(token)


@contextmanager
def analysis_window(batch_id, timestamp, new_event_ids=None):
    token = _analysis_window.set((batch_id, timestamp))
    new_token = _analysis_new_events.set(new_event_ids)
    try:
        yield
    finally:
        _analysis_new_events.reset(new_token)
        _analysis_window.reset(token)


def current_analysis_window():
    return _analysis_window.get()


def is_new_batch_evidence(evidence):
    window = current_analysis_window()
    if not window:
        return True
    ids = [item['event_id'] for item in evidence if item.get('event_id') is not None]
    if not ids:
        return False
    new_events = _analysis_new_events.get()
    if new_events is not None:
        return any(event_id in new_events for event_id in ids)
    with _db() as conn:
        for start in range(0, len(ids), 500):
            chunk = ids[start:start + 500]
            placeholders = ','.join('?' for _ in chunk)
            if conn.execute(
                f'SELECT 1 FROM analysis_events WHERE batch_id=? AND inserted=1 AND log_id IN ({placeholders}) LIMIT 1',
                [window[0], *chunk],
            ).fetchone():
                return True
        return False


def _log_dict(row):
    return dict(row)


def _alert_dict(row):
    item = dict(row)
    item['resolved'] = bool(item['resolved'])
    if item.get('external_rule_tags') is not None:
        item['external_rule_tags'] = json.loads(item['external_rule_tags'])
        if not isinstance(item['external_rule_tags'], list):
            raise ValueError('Invalid stored external rule tags')
    for key in ('evidence', 'affected_ips', 'affected_users', 'affected_paths',
                'affected_hosts', 'affected_domains', 'remediation'):
        item[key] = _json(item.pop(f'{key}_json'), [])
    return item


def add_log(source_ip, event_type, username, status, raw_log='', timestamp=None,
            hostname='', auth_method='', event_action='', method='', path='',
            status_code=None, user_agent='', deduplicate=False, structured_data_json=''):
    timestamp = timestamp or now_ts()
    with _db() as conn:
        if deduplicate:
            row = conn.execute("""SELECT * FROM logs WHERE timestamp=? AND source_ip=? AND event_type=?
                AND username=? AND status=? AND raw_log=? AND method=? AND path=? AND status_code IS ?
                AND structured_data_json=? LIMIT 1""",
                (timestamp, source_ip, event_type, username, status, raw_log, method, path, status_code,
                 structured_data_json)).fetchone()
            if row:
                return _log_dict(row), False
        cursor = conn.execute("""INSERT INTO logs
            (timestamp,source_ip,event_type,username,status,raw_log,hostname,auth_method,event_action,method,path,status_code,user_agent,structured_data_json)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
            timestamp, source_ip, event_type, username, status, raw_log, hostname,
            auth_method, event_action, method, path, status_code, user_agent, structured_data_json,
        ))
        entry = conn.execute('SELECT * FROM logs WHERE id=?', (cursor.lastrowid,)).fetchone()
        return (_log_dict(entry), True) if deduplicate else _log_dict(entry)


def get_logs(limit=100, event_type=None, search=None):
    if limit <= 0:
        return []
    query = 'SELECT * FROM logs'
    clauses, params = [], []
    if event_type:
        clauses.append('event_type=?'); params.append(event_type)
    if search:
        needle = f'%{search}%'
        clauses.append('(source_ip LIKE ? OR username LIKE ? OR path LIKE ? OR raw_log LIKE ?)')
        params.extend([needle] * 4)
    if clauses:
        query += ' WHERE ' + ' AND '.join(clauses)
    query += ' ORDER BY id DESC LIMIT ?'
    params.append(min(int(limit), 5000))
    with _db() as conn:
        return [_log_dict(row) for row in conn.execute(query, params).fetchall()]


def get_logs_after(log_id):
    with _db() as conn:
        return [_log_dict(row) for row in conn.execute('SELECT * FROM logs WHERE id>? ORDER BY id', (log_id,))]


def get_event_timestamps(start, end):
    with _db() as conn:
        return [row[0] for row in conn.execute(
            'SELECT DISTINCT timestamp FROM logs WHERE timestamp>=? AND timestamp<=? ORDER BY timestamp',
            (start, end),
        )]


def get_event_line_metadata(log_ids):
    log_ids = list({int(value) for value in log_ids if value is not None})
    if not log_ids:
        return {}
    metadata = {}
    with _db() as conn:
        for start in range(0, len(log_ids), 500):
            chunk = log_ids[start:start + 500]
            placeholders = ','.join('?' for _ in chunk)
            rows = conn.execute(
                f"""SELECT l.id,ae.line_number,ae.source,ll.path,ll.file_line_number FROM logs l
                    LEFT JOIN analysis_events ae
                      ON ae.batch_id=l.origin_batch_id AND ae.log_id=l.id
                    LEFT JOIN live_lines ll ON ll.batch_id=ae.batch_id AND ll.line_number=ae.line_number
                    WHERE l.id IN ({placeholders})""", chunk,
            )
            metadata.update({
                row['id']: {'line_number': row['line_number'], 'source': row['source'],
                            'file_path': row['path'], 'file_line_number': row['file_line_number']}
                for row in rows
            })
    return metadata


def get_logs_since(minutes, status=None, event_type=None):
    clauses, params = [], []
    if status:
        clauses.append('status=?'); params.append(status)
    if event_type:
        clauses.append('event_type=?'); params.append(event_type)
    window = current_analysis_window()
    if window:
        _, latest = window
        cutoff = datetime.fromtimestamp(
            _timestamp_epoch(latest) - minutes * 60, timezone.utc
        ).strftime('%Y-%m-%d %H:%M:%S')
        clauses.extend(['timestamp>=?', 'timestamp<=?'])
        with _db() as conn:
            query = 'SELECT * FROM logs WHERE ' + ' AND '.join(clauses) + ' ORDER BY timestamp,id'
            return [_log_dict(row) for row in conn.execute(
                query, [*params, cutoff, latest]
            ).fetchall()]
    filters = ' AND '.join(clauses)
    latest_query = 'SELECT MAX(timestamp) FROM logs'
    if filters:
        latest_query += ' WHERE ' + filters + ' AND timestamp<=?'
    else:
        latest_query += ' WHERE timestamp<=?'
    with _db() as conn:
        latest = conn.execute(latest_query, [*params, now_ts()]).fetchone()[0]
        if latest is None:
            return []
        cutoff = datetime.strptime(latest, '%Y-%m-%d %H:%M:%S').replace(
            tzinfo=timezone.utc
        ).timestamp() - minutes * 60
        cutoff = datetime.fromtimestamp(cutoff, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        query = 'SELECT * FROM logs WHERE ' + ' AND '.join(
            clauses + ['timestamp>=?', 'timestamp<=?']
        )
        params.extend([cutoff, latest])
        query += ' ORDER BY timestamp,id'
        return [_log_dict(row) for row in conn.execute(query, params).fetchall()]


def get_latest_log_timestamp():
    if current_analysis_window():
        return current_analysis_window()[1]
    with _db() as conn:
        return conn.execute(
            'SELECT MAX(timestamp) FROM logs WHERE timestamp<=?', (now_ts(),)
        ).fetchone()[0]


def _live_window(conn, minutes):
    eligible_latest = datetime.fromtimestamp(
        _timestamp_epoch(now_ts()) + 5 * 60, timezone.utc
    ).strftime('%Y-%m-%d %H:%M:%S')
    anchor = conn.execute(
        'SELECT MAX(timestamp) FROM logs WHERE timestamp<=?', (eligible_latest,)
    ).fetchone()[0]
    if anchor is None:
        return None, None
    start = datetime.fromtimestamp(
        _timestamp_epoch(anchor) - minutes * 60, timezone.utc
    ).strftime('%Y-%m-%d %H:%M:%S')
    return start, anchor


def _top_live_entities(conn, column, start, anchor):
    rows = conn.execute(f'''SELECT {column} AS value,COUNT(*) AS count
                            FROM logs
                            WHERE timestamp>=? AND timestamp<=? AND {column} NOT IN ('','-')
                            GROUP BY {column}
                            ORDER BY count DESC,value
                            LIMIT 10''', (start, anchor)).fetchall()
    return [{'value': row['value'], 'count': row['count']} for row in rows]


def get_live_entities(minutes):
    if minutes not in (5, 15, 60):
        raise ValueError('minutes must be 5, 15, or 60')
    with _db() as conn:
        start, anchor = _live_window(conn, minutes)
        if anchor is None:
            return {'minutes': minutes, 'anchor': None, 'ips': [], 'users': [], 'paths': []}
        ips = _top_live_entities(conn, 'source_ip', start, anchor)
        for item in ips:
            row = conn.execute(
                '''SELECT source,bucket_start,score,top_features_json FROM ml_entity_scores
                   WHERE source_ip=? ORDER BY bucket_start DESC,source LIMIT 1''',
                (item['value'],),
            ).fetchone()
            if row:
                item['latest_score'] = {
                    'source': row['source'], 'timestamp': row['bucket_start'],
                    'score': row['score'], 'top_features': _json(row['top_features_json'], []),
                }
        return {
            'minutes': minutes,
            'anchor': anchor,
            'ips': ips,
            'users': _top_live_entities(conn, 'username', start, anchor),
            'paths': _top_live_entities(conn, 'path', start, anchor),
        }


def get_live_series():
    minutes = 60
    with _db() as conn:
        _, anchor = _live_window(conn, minutes)
        if anchor is None:
            return {'minutes': minutes, 'anchor': None, 'points': []}

        anchor_minute = datetime.strptime(anchor, '%Y-%m-%d %H:%M:%S').replace(
            tzinfo=timezone.utc, second=0, microsecond=0
        )
        first_minute = datetime.fromtimestamp(
            anchor_minute.timestamp() - (minutes - 1) * 60, timezone.utc
        )
        start = first_minute.strftime('%Y-%m-%d %H:%M:%S')
        end = anchor_minute.strftime('%Y-%m-%d %H:%M:%S')
        line_counts = {
            row['minute']: row['count'] for row in conn.execute(
                '''SELECT strftime('%Y-%m-%d %H:%M:00',timestamp) AS minute,COUNT(*) AS count
                   FROM logs WHERE timestamp>=? AND timestamp<=? GROUP BY minute''',
                (start, anchor),
            )
        }
        alert_counts = {}
        alert_rows = conn.execute(
            '''SELECT strftime('%Y-%m-%d %H:%M:00',event_timestamp) AS minute,COUNT(*) AS count
               FROM alerts WHERE event_timestamp>=? AND event_timestamp<=? GROUP BY minute
               UNION ALL
               SELECT strftime('%Y-%m-%d %H:%M:00',timestamp) AS minute,COUNT(*) AS count
               FROM alerts WHERE event_timestamp IS NULL AND timestamp>=? AND timestamp<=?
               GROUP BY minute''',
            (start, anchor, start, anchor),
        )
        for row in alert_rows:
            if row['minute']:
                alert_counts[row['minute']] = alert_counts.get(row['minute'], 0) + row['count']

        points = []
        for offset in range(minutes):
            minute = datetime.fromtimestamp(
                first_minute.timestamp() + offset * 60, timezone.utc
            ).strftime('%Y-%m-%d %H:%M:00')
            points.append({
                'minute': minute,
                'lines': line_counts.get(minute, 0),
                'alerts': alert_counts.get(minute, 0),
            })
        breakdown = {'rule': 0, 'ml': 0, 'severity': {}, 'tactics': {}}
        rows = conn.execute(
            '''SELECT a.detection_source,a.severity,a.tactic,COUNT(*) AS count
               FROM live_session s JOIN analysis_alerts ba ON ba.batch_id=s.batch_id
               JOIN alerts a ON a.id=ba.alert_id
               WHERE s.singleton=1 AND COALESCE(a.event_timestamp,a.timestamp)>=?
               AND COALESCE(a.event_timestamp,a.timestamp)<=?
               GROUP BY a.detection_source,a.severity,a.tactic''', (start, anchor)
        )
        for row in rows:
            breakdown[row['detection_source']] += row['count']
            breakdown['severity'][row['severity']] = breakdown['severity'].get(row['severity'], 0) + row['count']
            if row['detection_source'] == 'rule' and row['tactic']:
                breakdown['tactics'][row['tactic']] = breakdown['tactics'].get(row['tactic'], 0) + row['count']
        return {'minutes': minutes, 'anchor': anchor, 'points': points, 'breakdown': breakdown}


def add_alert(alert_type, severity, source_ip, description, mitre_id, mitre_technique,
              tactic='', evidence=None, affected_ips=None, affected_users=None,
              affected_paths=None, confidence='MEDIUM', remediation=None, fingerprint='', event_timestamp=None,
              affected_hosts=None, affected_domains=None, detection_source='rule',
              rule_origin='builtin', external_rule_id=None, external_rule_tags=None):
    if detection_source not in ('rule', 'ml'):
        raise ValueError('Unknown detection source')
    if detection_source == 'ml' and (
        alert_type != 'ml_anomaly' or severity not in ('LOW', 'MEDIUM')
        or mitre_id or mitre_technique or tactic
    ):
        raise ValueError('ML alerts must be unmapped and no higher than MEDIUM')
    if rule_origin not in ('builtin', 'sigma'):
        raise ValueError('Unknown rule origin')
    if rule_origin == 'sigma' and (detection_source != 'rule' or not external_rule_id):
        raise ValueError('Sigma alerts require a rule source and external rule ID')
    if rule_origin == 'sigma' and (mitre_id or mitre_technique or tactic):
        raise ValueError('Sigma rule tags are not verified MITRE mappings')
    if rule_origin != 'sigma' and (external_rule_id is not None or external_rule_tags is not None):
        raise ValueError('External rule metadata requires a Sigma rule origin')
    if rule_origin == 'sigma' and (
        not isinstance(external_rule_id, str) or len(external_rule_id) > 128
        or not isinstance(external_rule_tags, list) or len(external_rule_tags) > 64
        or any(not isinstance(tag, str) or not tag.startswith('attack.') or len(tag) > 128
               for tag in external_rule_tags)
    ):
        raise ValueError('Invalid Sigma rule metadata')
    values = (now_ts(), alert_type, severity, source_ip, description, mitre_id,
              mitre_technique, tactic, 0, json.dumps(evidence or []),
              json.dumps(affected_ips or []), json.dumps(affected_users or []),
              json.dumps(affected_paths or []), json.dumps(affected_hosts or []),
              json.dumps(affected_domains or []), confidence, json.dumps(remediation or []), fingerprint, event_timestamp,
              detection_source, rule_origin, external_rule_id,
              json.dumps(external_rule_tags) if external_rule_tags is not None else None)
    with _db() as conn:
        try:
            cursor = conn.execute("""INSERT INTO alerts
                (timestamp,alert_type,severity,source_ip,description,mitre_id,mitre_technique,tactic,resolved,
                 evidence_json,affected_ips_json,affected_users_json,affected_paths_json,affected_hosts_json,affected_domains_json,
                 confidence,remediation_json,fingerprint,event_timestamp,detection_source,
                 rule_origin,external_rule_id,external_rule_tags)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", values)
            row = conn.execute('SELECT * FROM alerts WHERE id=?', (cursor.lastrowid,)).fetchone()
        except sqlite3.IntegrityError:
            if not fingerprint:
                raise
            row = conn.execute('SELECT * FROM alerts WHERE fingerprint=?', (fingerprint,)).fetchone()
        return _alert_dict(row)


def get_alerts(resolved=False, severity=None, limit=100, search=None):
    if limit <= 0:
        return []
    query, params = 'SELECT a.*, ia.incident_id FROM alerts a LEFT JOIN incident_alerts ia ON ia.alert_id=a.id WHERE a.resolved=?', [int(bool(resolved))]
    if severity:
        query += ' AND a.severity=?'; params.append(severity)
    if search:
        needle = f'%{search}%'
        query += ' AND (a.alert_type LIKE ? OR a.source_ip LIKE ? OR a.description LIKE ?)'
        params.extend([needle] * 3)
    query += ' ORDER BY a.id DESC LIMIT ?'; params.append(min(int(limit), 1000))
    with _db() as conn:
        return [_alert_dict(row) for row in conn.execute(query, params).fetchall()]


def get_alert(alert_id):
    with _db() as conn:
        row = conn.execute('SELECT a.*, ia.incident_id FROM alerts a LEFT JOIN incident_alerts ia ON ia.alert_id=a.id WHERE a.id=?', (alert_id,)).fetchone()
        return _alert_dict(row) if row else None


def get_prompt_injection_alert(source_ip, timestamp, minutes):
    epoch = _timestamp_epoch(timestamp)
    cutoff = datetime.fromtimestamp(epoch - minutes * 60, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    end = datetime.fromtimestamp(epoch + minutes * 60, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    with _db() as conn:
        row = conn.execute(
            """SELECT a.*, ia.incident_id FROM alerts a
               LEFT JOIN incident_alerts ia ON ia.alert_id=a.id
               WHERE a.alert_type='ai_prompt_injection' AND a.source_ip=? AND a.resolved=0
               AND COALESCE(a.event_timestamp,a.timestamp)>=?
               AND COALESCE(a.event_timestamp,a.timestamp)<=?
               ORDER BY a.id DESC LIMIT 1""", (source_ip, cutoff, end)
        ).fetchone()
        return _alert_dict(row) if row else None


def update_prompt_injection_alert(alert_id, severity, evidence):
    with _db() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id=? AND alert_type='ai_prompt_injection' AND resolved=0",
                           (alert_id,)).fetchone()
        if not row:
            return None
        alert = _alert_dict(row)
        combined = alert['evidence'][:]
        seen = {item.get('event_id') or json.dumps(item, sort_keys=True) for item in combined}
        for item in evidence:
            key = item.get('event_id') or json.dumps(item, sort_keys=True)
            if key not in seen and len(combined) < 10:
                combined.append(item)
                seen.add(key)
        new_severity = 'MEDIUM' if severity == 'MEDIUM' or alert['severity'] == 'MEDIUM' else 'LOW'
        if combined == alert['evidence'] and new_severity == alert['severity']:
            return None
        conn.execute("UPDATE alerts SET severity=?,evidence_json=? WHERE id=?",
                     (new_severity, json.dumps(combined), alert_id))
        return get_alert(alert_id)


def ml_alert_exists_near(source_ip, timestamp, minutes):
    epoch = _timestamp_epoch(timestamp)
    start = datetime.fromtimestamp(epoch - minutes * 60, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    end = datetime.fromtimestamp(epoch + minutes * 60, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    with _db() as conn:
        return conn.execute(
            """SELECT 1 FROM alerts WHERE detection_source='ml' AND source_ip=?
               AND event_timestamp>=? AND event_timestamp<=? LIMIT 1""", (source_ip, start, end)
        ).fetchone() is not None


def enqueue_live_ml(batch_id, events, windows, path):
    with _db() as conn:
        conn.execute(
            "INSERT INTO ml_live_jobs(batch_id,events_json,windows_json,path) VALUES(?,?,?,?)",
            (batch_id, json.dumps(events), json.dumps(windows), path),
        )


def next_live_ml_job():
    with _db() as conn:
        row = conn.execute("SELECT * FROM ml_live_jobs ORDER BY id LIMIT 1").fetchone()
        if not row:
            return None
        job = dict(row)
        job['events'] = json.loads(job.pop('events_json'))
        job['windows'] = json.loads(job.pop('windows_json'))
        return job


def finish_live_ml_job(job_id):
    with _db() as conn:
        conn.execute("DELETE FROM ml_live_jobs WHERE id=?", (job_id,))


def has_pending_ml_events():
    with _db() as conn:
        return conn.execute("SELECT 1 FROM ml_pending_events LIMIT 1").fetchone() is not None


def create_analysis_batch(source, name, lines_read, ingested, duplicates, ignored, errors,
                          input_text='', source_counts=None):
    batch_id = uuid.uuid4().hex
    with _db() as conn:
        conn.execute(
            """INSERT INTO analysis_batches
               (id,source,name,created_at,status,lines_read,ingested,duplicates,ignored,errors_json,
                input_text,source_counts_json)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (batch_id, source, name, now_ts(), 'completed', lines_read, ingested,
             duplicates, ignored, json.dumps(errors), input_text, json.dumps(source_counts or {})),
        )
    return batch_id


def get_live_offset(path):
    with _db() as conn:
        row = conn.execute('SELECT * FROM live_offsets WHERE path=?', (path,)).fetchone()
        return dict(row) if row else None


def get_live_configuration():
    with _db() as conn:
        row = conn.execute('SELECT files_json,running,ai_auto FROM live_configuration WHERE singleton=1').fetchone()
        return {'files': _json(row['files_json'], []), 'running': bool(row['running']),
                'ai_auto': bool(row['ai_auto'])} if row else {
            'files': [], 'running': False, 'ai_auto': False,
        }


def save_live_configuration(files, running, ai_auto=None):
    with ai_provider_start_lock if ai_auto is not None else nullcontext():
        with _db() as conn:
            conn.execute('''INSERT INTO live_configuration(singleton,files_json,running,ai_auto) VALUES(1,?,?,?)
                            ON CONFLICT(singleton) DO UPDATE SET files_json=excluded.files_json,
                            running=excluded.running,
                            ai_auto=CASE WHEN ? IS NULL THEN live_configuration.ai_auto ELSE excluded.ai_auto END''',
                         (json.dumps(files), int(running), int(bool(ai_auto)), ai_auto))
            if ai_auto is False:
                conn.execute('DELETE FROM ai_triage_jobs')


def get_live_summary():
    with _db() as conn:
        row = conn.execute('''SELECT b.*,
                            (SELECT COUNT(*) FROM analysis_alerts a WHERE a.batch_id=b.id) AS alerts_created,
                            (SELECT MAX(l.timestamp) FROM analysis_events e JOIN logs l ON l.id=e.log_id
                             WHERE e.batch_id=b.id) AS last_event_time
                            FROM live_session s JOIN analysis_batches b ON b.id=s.batch_id
                            WHERE s.singleton=1''').fetchone()
        events = conn.execute('''SELECT COUNT(*) FILTER (WHERE kind='rotation') rotations,
                              COUNT(*) FILTER (WHERE kind='truncation') truncations,
                              COUNT(*) FILTER (WHERE kind='oversized_line') oversized_lines,
                              COALESCE(MAX(possible_gap),0) possible_gap FROM live_ingestion_events''').fetchone()
        return {
            'batch_id': row['id'] if row else None,
            'lines_processed': row['lines_read'] if row else 0,
            'parse_errors': len(_json(row['errors_json'], [])) if row else 0,
            'alerts_created': row['alerts_created'] if row else 0,
            'last_event_time': row['last_event_time'] if row else None,
            'rotations_detected': events['rotations'],
            'truncations_detected': events['truncations'],
            'oversized_lines': events['oversized_lines'],
            'possible_gap': bool(events['possible_gap']),
        }


def get_live_file_stats():
        with _db() as conn:
            line_rows = conn.execute('''SELECT ll.path, COUNT(*) AS lines_processed,
                                        SUM(CASE WHEN al.status='error' THEN 1 ELSE 0 END) AS parse_errors
                                        FROM live_session s
                                        JOIN live_lines ll ON ll.batch_id=s.batch_id
                                        JOIN analysis_lines al ON al.batch_id=ll.batch_id
                                            AND al.line_number=ll.line_number
                                        WHERE s.singleton=1
                                        GROUP BY ll.path''').fetchall()
            event_rows = conn.execute('''SELECT path,
                                         SUM(CASE WHEN kind='rotation' THEN 1 ELSE 0 END) AS rotations,
                                         SUM(CASE WHEN kind='truncation' THEN 1 ELSE 0 END) AS truncations,
                                         SUM(CASE WHEN kind='oversized_line' THEN 1 ELSE 0 END) AS oversized_lines,
                                         MAX(possible_gap) AS possible_gap
                                         FROM live_ingestion_events GROUP BY path''').fetchall()
        result = {
            row['path']: {
                'lines_processed': row['lines_processed'],
                'parse_errors': row['parse_errors'],
                'rotations': 0,
                'truncations': 0,
                'oversized_lines': 0,
                'possible_gap': False,
            }
            for row in line_rows
        }
        for row in event_rows:
            result.setdefault(row['path'], {
                'lines_processed': 0,
                'parse_errors': 0,
                'rotations': 0,
                'truncations': 0,
                'oversized_lines': 0,
                'possible_gap': False,
            }).update({
                'rotations': row['rotations'],
                'truncations': row['truncations'],
                'oversized_lines': row['oversized_lines'],
                'possible_gap': bool(row['possible_gap']),
            })
        return result


def get_live_feed(since=0, limit=100):
    with _db() as conn:
        rows = conn.execute('''SELECT a.*,ia.incident_id FROM live_session s
                            JOIN analysis_alerts ba ON ba.batch_id=s.batch_id
                            JOIN alerts a ON a.id=ba.alert_id
                            LEFT JOIN incident_alerts ia ON ia.alert_id=a.id
                            WHERE s.singleton=1 AND a.id>? ORDER BY a.id LIMIT ?''',
                            (since, limit)).fetchall()
        alerts = [_alert_dict(row) for row in rows]
    return [{'id': alert['id'], 'alert': alert,
             'incident': get_incident(alert['incident_id'], include_details=False) if alert['incident_id'] else None}
            for alert in alerts]


def get_live_prompt_injection_updates(since, limit=200):
    with _db() as conn:
        rows = conn.execute('''SELECT a.*,ia.incident_id FROM live_session s
                            JOIN analysis_alerts ba ON ba.batch_id=s.batch_id
                            JOIN alerts a ON a.id=ba.alert_id
                            LEFT JOIN incident_alerts ia ON ia.alert_id=a.id
                            WHERE s.singleton=1 AND a.alert_type='ai_prompt_injection' AND a.id<=?
                            ORDER BY a.id DESC LIMIT ?''', (since, limit)).fetchall()
        return [_alert_dict(row) for row in rows]


def get_live_anomalies(since=0, limit=100):
    with _db() as conn:
        rows = conn.execute(
            '''SELECT a.*,ia.incident_id FROM live_session s
               JOIN analysis_alerts ba ON ba.batch_id=s.batch_id
               JOIN alerts a ON a.id=ba.alert_id
               LEFT JOIN incident_alerts ia ON ia.alert_id=a.id
               WHERE s.singleton=1 AND a.detection_source='ml' AND a.id>?
               ORDER BY a.id LIMIT ?''', (since, limit)
        ).fetchall()
        alerts = [_alert_dict(row) for row in rows]
    items = []
    for alert in alerts:
        evidence = alert['evidence'][0] if alert['evidence'] else {}
        items.append({
            'id': alert['id'], 'incident_id': alert['incident_id'], 'source_ip': alert['source_ip'],
            'source': evidence.get('event_type'), 'timestamp': alert['event_timestamp'] or alert['timestamp'],
            'score': evidence.get('score'), 'top_features': evidence.get('top_features', []),
        })
    return items


def save_live_ml_score(result):
    with _db() as conn:
        conn.execute(
            '''INSERT INTO ml_entity_scores(source,source_ip,bucket_start,score,top_features_json)
               SELECT ?,?,?,?,? WHERE EXISTS
                 (SELECT 1 FROM ml_entities WHERE source=? AND source_ip=?)
               ON CONFLICT(source,source_ip) DO UPDATE SET
               bucket_start=excluded.bucket_start,score=excluded.score,top_features_json=excluded.top_features_json
               WHERE excluded.bucket_start>=ml_entity_scores.bucket_start''',
            (result['source'], result['source_ip'], result['bucket_start'], result['score'],
             json.dumps(result['top_features']), result['source'], result['source_ip']),
        )


def get_live_ai_stats():
    with _db() as conn:
        queue = conn.execute('SELECT COUNT(*) FROM ai_triage_jobs').fetchone()[0]
        analyses = conn.execute(
            '''SELECT MAX(created_at) AS last_analysis,
                      SUM(CASE WHEN created_at>=datetime(?, '-1 hour') AND created_at<=? THEN 1 ELSE 0 END) AS last_hour,
                      SUM(CASE WHEN provider='fallback' THEN 1 ELSE 0 END) AS fallbacks
               FROM ai_analyses''', (now_ts(), now_ts())
        ).fetchone()
        latest = conn.execute(
            'SELECT provider FROM ai_analyses ORDER BY created_at DESC,id DESC LIMIT 1'
        ).fetchone()
        return {'queue_depth': queue, 'last_analysis_time': analyses['last_analysis'],
                'analyses_last_hour': analyses['last_hour'] or 0, 'fallback_count': analyses['fallbacks'] or 0,
                'last_provider': latest['provider'] if latest else None}


def get_live_incidents(limit=1000):
    with _db() as conn:
        rows = conn.execute('''SELECT DISTINCT i.* FROM live_session s
                            JOIN analysis_batches b ON b.id=s.batch_id
                            JOIN analysis_alerts ba ON ba.batch_id=b.id
                            JOIN alerts a ON a.id=ba.alert_id AND a.timestamp>=b.created_at
                            JOIN incident_alerts ia ON ia.alert_id=a.id
                            JOIN incidents i ON i.id=ia.incident_id
                            WHERE s.singleton=1
                            ORDER BY i.updated_at DESC,i.id DESC
                            LIMIT ?''', (min(max(int(limit), 1), 1000),)).fetchall()
        return [_incident_dict(row) for row in rows]


def live_batch():
    with _db() as conn:
        row = conn.execute('SELECT batch_id FROM live_session WHERE singleton=1').fetchone()
        if row and row['batch_id']:
            batch = conn.execute('SELECT id,lines_read FROM analysis_batches WHERE id=?',
                                 (row['batch_id'],)).fetchone()
            if batch:
                return dict(batch)
        batch_id = create_analysis_batch('live', 'Live session', 0, 0, 0, 0, [])
        conn.execute('''INSERT INTO live_session(singleton,batch_id) VALUES(1,?)
                        ON CONFLICT(singleton) DO UPDATE SET batch_id=excluded.batch_id''', (batch_id,))
        return {'id': batch_id, 'lines_read': 0}


def append_live_batch(batch_id, lines_read, ingested, duplicates, ignored, errors, source_counts):
    with _db() as conn:
        row = conn.execute('SELECT errors_json,source_counts_json FROM analysis_batches WHERE id=?',
                           (batch_id,)).fetchone()
        if row is None:
            raise ValueError('Live analysis batch not found')
        counts = _json(row['source_counts_json'], {})
        for source, values in source_counts.items():
            totals = counts.setdefault(source, {})
            for key, value in values.items():
                totals[key] = totals.get(key, 0) + value
        conn.execute('''UPDATE analysis_batches SET lines_read=lines_read+?, ingested=ingested+?,
                     duplicates=duplicates+?, ignored=ignored+?, errors_json=?, source_counts_json=?
                     WHERE id=?''', (lines_read, ingested, duplicates, ignored,
                                     json.dumps(_json(row['errors_json'], []) + errors),
                                     json.dumps(counts), batch_id))


def set_live_offset(path, inode, device, offset, file_line_number, head_size, head_hash,
                    discarding_line=False):
    with _db() as conn:
        conn.execute('''INSERT INTO live_offsets
                        (path,inode,device,offset,line_number,head_size,head_hash,discarding_line)
                        VALUES(?,?,?,?,?,?,?,?)
                        ON CONFLICT(path) DO UPDATE SET inode=excluded.inode,device=excluded.device,
                        offset=excluded.offset,line_number=excluded.line_number,
                        head_size=excluded.head_size,head_hash=excluded.head_hash,
                        discarding_line=excluded.discarding_line''',
                     (path, inode, device, offset, file_line_number, head_size, head_hash,
                      int(discarding_line)))


def add_live_ingestion_event(path, kind, detail, lines_drained=0, possible_gap=False):
    with _db() as conn:
        conn.execute('''INSERT INTO live_ingestion_events
                        (path,kind,detail,lines_drained,possible_gap,created_at) VALUES(?,?,?,?,?,?)''',
                     (path, kind, detail, lines_drained, int(possible_gap), now_ts()))


def get_live_ingestion_events(limit=None):
    with _db() as conn:
        if limit is None:
            rows = conn.execute('SELECT * FROM live_ingestion_events ORDER BY id').fetchall()
        else:
            rows = conn.execute('SELECT * FROM live_ingestion_events ORDER BY id DESC LIMIT ?', (limit,)).fetchall()
            rows.reverse()
        return [dict(row) for row in rows]


def save_live_checkpoint(path, inode, device, offset, file_line_number, batch_id, start_line, count,
                         display_path, head_size, head_hash):
    with _db() as conn:
        set_live_offset(path, inode, device, offset, file_line_number, head_size, head_hash)
        conn.executemany('INSERT INTO live_lines(batch_id,line_number,path,file_line_number) VALUES(?,?,?,?)',
                         ((batch_id, start_line + index + 1, display_path, file_line_number - count + index + 1)
                          for index in range(count)))


def link_analysis_event(batch_id, log_id, inserted, line_number=None, source=''):
    with _db() as conn:
        conn.execute(
            """INSERT INTO analysis_events(batch_id,log_id,inserted,line_number,source) VALUES(?,?,?,?,?)
               ON CONFLICT(batch_id,log_id) DO UPDATE SET
               inserted=MAX(inserted,excluded.inserted),
               line_number=COALESCE(analysis_events.line_number,excluded.line_number),
               source=CASE WHEN analysis_events.source='' THEN excluded.source ELSE analysis_events.source END""",
            (batch_id, log_id, int(inserted), line_number, source),
        )
        if inserted:
            conn.execute('UPDATE logs SET origin_batch_id=? WHERE id=?', (batch_id, log_id))


def save_analysis_lines(batch_id, line_results, source_counts):
    with _db() as conn:
        for item in line_results:
            conn.execute(
                """INSERT OR REPLACE INTO analysis_lines
                   (batch_id,line_number,source,status,raw_line,log_id,error,format)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (batch_id, item['line_number'], item.get('source'), item['status'],
                 item.get('raw_line', ''), item.get('log_id'), item.get('error'), item.get('format', '')),
            )
        if source_counts is not None:
            conn.execute(
                'UPDATE analysis_batches SET source_counts_json=? WHERE id=?',
                (json.dumps(source_counts), batch_id),
            )


def finish_analysis_batch(batch_id, ingested, duplicates):
    with _db() as conn:
        conn.execute(
            'UPDATE analysis_batches SET ingested=?, duplicates=? WHERE id=?',
            (ingested, duplicates, batch_id),
        )


def link_analysis_alert(batch_id, alert_id, incident_relation=''):
    with _db() as conn:
        conn.execute(
            'INSERT OR IGNORE INTO analysis_alerts(batch_id,alert_id,incident_relation) VALUES(?,?,?)',
            (batch_id, alert_id, incident_relation),
        )


def snapshot_analysis_incidents(batch_id, only_missing=False):
    with _db() as conn:
        query = """SELECT ba.alert_id, i.* FROM analysis_alerts ba
            JOIN incident_alerts ia ON ia.alert_id=ba.alert_id
            JOIN incidents i ON i.id=ia.incident_id WHERE ba.batch_id=?"""
        if only_missing:
            query += ' AND ba.incident_snapshot_json IS NULL'
        rows = conn.execute(query, (batch_id,)).fetchall()
        for row in rows:
            incident = _incident_dict(row)
            snapshot = {key: incident[key] for key in
                        ('id', 'severity', 'status', 'risk_score', 'summary', 'entities')}
            query = 'UPDATE analysis_alerts SET incident_snapshot_json=? WHERE batch_id=? AND alert_id=?'
            if only_missing:
                query += ' AND incident_snapshot_json IS NULL'
            conn.execute(query,
                         (json.dumps(snapshot), batch_id, row['alert_id']))


def _batch_dict(row):
    batch = dict(row)
    batch['batch_id'] = batch['id']
    batch['errors'] = _json(batch.pop('errors_json'), [])
    batch['source_counts'] = _json(batch.pop('source_counts_json', '{}'), {})
    batch.pop('input_text', None)
    return batch


def list_analysis_batches(limit=100, offset=0):
    with _db() as conn:
        rows = conn.execute(
            """SELECT b.*, (SELECT COUNT(*) FROM analysis_alerts ba WHERE ba.batch_id=b.id)
               AS alerts_created FROM analysis_batches b ORDER BY b.created_at DESC, b.rowid DESC
               LIMIT ? OFFSET ?""", (limit, offset),
        ).fetchall()
        return [_batch_dict(row) for row in rows]


def get_analysis_batch(batch_id):
    with _db() as conn:
        row = conn.execute('SELECT * FROM analysis_batches WHERE id=?', (batch_id,)).fetchone()
        if not row:
            return None
        batch = _batch_dict(row)
        batch['input_text'] = row['input_text'] if 'input_text' in row.keys() else ''
        batch['line_results'] = [
            dict(item) for item in conn.execute(
                """SELECT line_number,source,status,raw_line,log_id,error,format
                   FROM analysis_lines WHERE batch_id=? ORDER BY line_number""", (batch_id,)
            )
        ]
        if batch['source'] == 'live':
            provenance = {
                item['line_number']: dict(item)
                for item in conn.execute('SELECT line_number,path,file_line_number FROM live_lines WHERE batch_id=?',
                                         (batch_id,))
            }
            for item in batch['line_results']:
                item.update(provenance.get(item['line_number'], {}))
        batch['unclassified_lines'] = [
            item for item in batch['line_results'] if item['status'] == 'unclassified'
        ]
        batch['events'] = [
            dict(event) for event in conn.execute(
                """SELECT l.*, ae.inserted AS batch_inserted, ae.line_number, ae.source AS batch_source
                   FROM logs l
                   JOIN analysis_events ae ON ae.log_id=l.id
                   WHERE ae.batch_id=? ORDER BY l.timestamp,l.id""", (batch_id,)
            )
        ]
        batch['alerts'] = [
            _alert_dict(alert) for alert in conn.execute(
                """SELECT a.*, ba.incident_relation, ba.incident_snapshot_json,
                   ia.incident_id, i.severity AS incident_severity,
                   i.status AS incident_status FROM alerts a
                   JOIN analysis_alerts ba ON ba.alert_id=a.id
                   LEFT JOIN incident_alerts ia ON ia.alert_id=a.id
                   LEFT JOIN incidents i ON i.id=ia.incident_id
                   WHERE ba.batch_id=? ORDER BY a.id""", (batch_id,)
            )
        ]
        for alert in batch['alerts']:
            alert['incident_snapshot'] = _json(alert.pop('incident_snapshot_json'), None)
        batch['alerts_created'] = len(batch['alerts'])
        matched_ids = {
            item['event_id'] for alert in batch['alerts'] for item in alert['evidence']
            if item.get('event_id') is not None
        }
        batch['unmatched_events'] = [
            event for event in batch['events'] if event['id'] not in matched_ids
        ]
        return batch


def rename_analysis_batch(batch_id, name):
    with _db() as conn:
        return conn.execute(
            'UPDATE analysis_batches SET name=? WHERE id=?', (name, batch_id)
        ).rowcount > 0

def delete_analysis_batch(batch_id):
    with _db() as conn:
        return conn.execute('DELETE FROM analysis_batches WHERE id=?', (batch_id,)).rowcount > 0


def resolve_alert(alert_id):
    with _db() as conn:
        return conn.execute('UPDATE alerts SET resolved=1 WHERE id=?', (alert_id,)).rowcount > 0


def resolve_bulk(ids):
    ids = list({int(value) for value in ids if str(value).isdigit()})
    if not ids:
        return 0
    placeholders = ','.join('?' for _ in ids)
    with _db() as conn:
        return conn.execute(f'UPDATE alerts SET resolved=1 WHERE id IN ({placeholders})', ids).rowcount


def alert_exists_since(alert_type, source_ip, minutes, reference_time=None, event_type=None):
    reference = reference_time or now_ts()
    cutoff_epoch = _timestamp_epoch(reference) - minutes * 60
    cutoff = datetime.fromtimestamp(cutoff_epoch, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    with _db() as conn:
        rows = conn.execute("""SELECT evidence_json FROM alerts WHERE alert_type=? AND source_ip=? AND resolved=0
            AND COALESCE(event_timestamp,timestamp)>=? AND COALESCE(event_timestamp,timestamp)<=?""",
            (alert_type, source_ip, cutoff, reference))
        for row in rows:
            if event_type is None or any(
                item.get('event_type') == event_type
                for item in _json(row['evidence_json'], []) if isinstance(item, dict)
            ):
                return True
        return False


def alert_exists_fingerprint(fingerprint):
    if not fingerprint:
        return False
    with _db() as conn:
        return conn.execute('SELECT 1 FROM alerts WHERE fingerprint=? LIMIT 1', (fingerprint,)).fetchone() is not None


def get_stats():
    with _db() as conn:
        active = conn.execute('SELECT COUNT(*) total, SUM(severity="CRITICAL") critical, SUM(severity="HIGH") high FROM alerts WHERE resolved=0').fetchone()
        recent_cutoff = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(time.time() - 3600))
        day_cutoff = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(time.time() - 86400))
        return {
            'total_logs': conn.execute('SELECT COUNT(*) FROM logs').fetchone()[0],
            'total_alerts': active['total'] or 0,
            'critical_alerts': active['critical'] or 0,
            'high_alerts': active['high'] or 0,
            'open_incidents': conn.execute("SELECT COUNT(*) FROM incidents WHERE status IN ('New','Open','Investigating')").fetchone()[0],
            'recent_logs': conn.execute('SELECT COUNT(*) FROM logs WHERE timestamp>=?', (recent_cutoff,)).fetchone()[0],
            'resolved_today': conn.execute('SELECT COUNT(*) FROM alerts WHERE resolved=1 AND timestamp>=?', (day_cutoff,)).fetchone()[0],
        }


def get_event_source_counts():
    with _db() as conn:
        return {row['event_type']: row['count'] for row in conn.execute(
            'SELECT event_type, COUNT(*) AS count FROM logs GROUP BY event_type'
        )}


def get_dashboard_records(kind, limit=25, offset=0, search=None, source=None,
                          severity=None, status=None):
    """Return one paginated, filtered view of the records behind a dashboard KPI."""
    params, clauses = [], []
    if kind == 'events':
        table, select, ordering = 'logs', '*', 'id DESC'
        if source:
            clauses.append('event_type=?')
            params.append(source)
        if status:
            clauses.append('status=?')
            params.append(status)
        search_columns = ('source_ip', 'username', 'path', 'raw_log', 'event_type', 'hostname')
        convert = _log_dict
    elif kind in ('findings', 'critical'):
        table = 'alerts a LEFT JOIN incident_alerts ia ON ia.alert_id=a.id'
        select, ordering = 'a.*, ia.incident_id', 'a.id DESC'
        clauses.append('a.resolved=0')
        if kind == 'critical':
            clauses.append("a.severity='CRITICAL'")
        elif severity:
            clauses.append('a.severity=?')
            params.append(severity)
        search_columns = ('a.alert_type', 'a.source_ip', 'a.description', 'a.affected_users_json',
                          'a.affected_paths_json', 'a.affected_hosts_json', 'a.affected_domains_json',
                          'a.evidence_json', 'ia.incident_id')
        convert = _alert_dict
    elif kind == 'incidents':
        table, select, ordering = 'incidents', '*', 'updated_at DESC, id DESC'
        clauses.append("status IN ('New','Open','Investigating')")
        if status:
            clauses.append('status=?')
            params.append(status)
        if severity:
            clauses.append('severity=?')
            params.append(severity)
        search_columns = ('id', 'title', 'summary', 'entities_json')
        convert = _incident_dict
    else:
        raise ValueError('Unknown dashboard record type')
    if search:
        clauses.append('(' + ' OR '.join(f'{column} LIKE ?' for column in search_columns) + ')')
        params.extend([f'%{search}%'] * len(search_columns))
    where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
    with _db() as conn:
        conn.execute('BEGIN')
        total = conn.execute(f'SELECT COUNT(*) FROM {table}{where}', params).fetchone()[0]
        rows = conn.execute(
            f'SELECT {select} FROM {table}{where} ORDER BY {ordering} LIMIT ? OFFSET ?',
            [*params, limit, offset],
        ).fetchall()
        return {'total': total, 'items': [convert(row) for row in rows], 'limit': limit, 'offset': offset}


def save_intel(ip, is_malicious, score, country, source, provenance=None):
    with _db() as conn:
        conn.execute("""INSERT INTO intel(ip_address,is_malicious,reputation_score,country,source,last_checked,provenance_json)
            VALUES(?,?,?,?,?,?,?) ON CONFLICT(ip_address) DO UPDATE SET
            is_malicious=excluded.is_malicious,reputation_score=excluded.reputation_score,
            country=excluded.country,source=excluded.source,last_checked=excluded.last_checked,
            provenance_json=excluded.provenance_json""", (
            ip, None if is_malicious is None else int(bool(is_malicious)),
            None if score is None else int(score), country or 'Unknown', source or '',
            now_ts(), json.dumps(provenance or {}),
        ))


def get_intel_all(limit=20):
    with _db() as conn:
        rows = conn.execute('SELECT * FROM intel ORDER BY last_checked DESC LIMIT ?', (min(int(limit), 1000),)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            if item['is_malicious'] is not None:
                item['is_malicious'] = bool(item['is_malicious'])
            item['provenance'] = _json(item.pop('provenance_json'), {})
            result.append(item)
        return result


def get_cached_intel(ip, max_age_seconds=3600):
    cutoff = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(time.time() - max_age_seconds))
    with _db() as conn:
        row = conn.execute('SELECT * FROM intel_cache WHERE ip_address=? AND fetched_at>=?', (ip, cutoff)).fetchone()
        if not row:
            return None
        return {'result': _json(row['result_json'], {}), 'provenance': _json(row['provenance_json'], {}), 'fetched_at': row['fetched_at']}


def save_cached_intel(ip, result, provenance=None):
    with _db() as conn:
        conn.execute("""INSERT INTO intel_cache(ip_address,fetched_at,result_json,provenance_json)
            VALUES(?,?,?,?) ON CONFLICT(ip_address) DO UPDATE SET
            fetched_at=excluded.fetched_at,result_json=excluded.result_json,provenance_json=excluded.provenance_json""",
            (ip, now_ts(), json.dumps(result), json.dumps(provenance or {})))


def _incident_dict(row):
    if not row:
        return None
    result = dict(row)
    result['severity_override'] = bool(result.get('severity_override', 0))
    for key in ('risk_factors', 'entities', 'threat_intel', 'mitre'):
        result[key] = _json(result.pop(f'{key}_json'), {} if key in ('risk_factors', 'entities', 'threat_intel') else [])
    return result


def create_incident(incident, alert_ids=(), actor='system'):
    incident = dict(incident)
    incident.setdefault('id', f"INC-{uuid.uuid4().hex[:12].upper()}")
    incident.setdefault('status', 'New')
    incident.setdefault('created_at', now_ts())
    incident.setdefault('updated_at', now_ts())
    with _db() as conn:
        conn.execute("""INSERT INTO incidents
            (id,title,status,severity,risk_score,risk_factors_json,entities_json,summary,first_seen,last_seen,
             created_at,updated_at,threat_intel_json,mitre_json,false_positive_reason)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
            title=excluded.title,severity=CASE WHEN incidents.severity_override=0 THEN excluded.severity ELSE incidents.severity END,
            risk_score=excluded.risk_score,
            risk_factors_json=excluded.risk_factors_json,entities_json=excluded.entities_json,
            summary=excluded.summary,last_seen=excluded.last_seen,updated_at=excluded.updated_at,
            threat_intel_json=excluded.threat_intel_json,mitre_json=excluded.mitre_json""", (
            incident['id'], incident.get('title', 'Security incident'), incident['status'],
            incident.get('severity', 'LOW'), int(incident.get('risk_score', 0)),
            json.dumps(incident.get('risk_factors', {})), json.dumps(incident.get('entities', {})),
            incident.get('summary', ''), incident.get('first_seen', incident['created_at']),
            incident.get('last_seen', incident['updated_at']), incident['created_at'], incident['updated_at'],
            json.dumps(incident.get('threat_intel', {})), json.dumps(incident.get('mitre', [])),
            incident.get('false_positive_reason', ''),
        ))
        for alert_id in alert_ids:
            conn.execute('INSERT OR IGNORE INTO incident_alerts(incident_id,alert_id) VALUES(?,?)', (incident['id'], alert_id))
        return _incident_dict(conn.execute('SELECT * FROM incidents WHERE id=?', (incident['id'],)).fetchone())


def get_incident(incident_id, include_details=True):
    with _db() as conn:
        row = conn.execute('SELECT * FROM incidents WHERE id=?', (incident_id,)).fetchone()
        incident = _incident_dict(row)
        if incident and include_details:
            incident['alerts'] = [_alert_dict(r) for r in conn.execute(
                'SELECT a.* FROM alerts a JOIN incident_alerts ia ON ia.alert_id=a.id WHERE ia.incident_id=? ORDER BY a.timestamp,a.id',
                (incident_id,)).fetchall()]
            incident['notes'] = [dict(r) for r in conn.execute('SELECT * FROM incident_notes WHERE incident_id=? ORDER BY id', (incident_id,)).fetchall()]
            incident['history'] = [dict(r) for r in conn.execute('SELECT * FROM incident_history WHERE incident_id=? ORDER BY id', (incident_id,)).fetchall()]
            incident['analyses'] = [_analysis_dict(r) for r in conn.execute('SELECT * FROM ai_analyses WHERE incident_id=? ORDER BY id DESC', (incident_id,)).fetchall()]
        return incident


def get_incidents(status=None, limit=200, search=None):
    query, params, clauses = 'SELECT * FROM incidents', [], []
    if status:
        clauses.append('status=?'); params.append(status)
    if search:
        needle = f'%{search}%'
        clauses.append('(id LIKE ? OR title LIKE ? OR summary LIKE ?)'); params.extend([needle] * 3)
    if clauses:
        query += ' WHERE ' + ' AND '.join(clauses)
    query += ' ORDER BY updated_at DESC LIMIT ?'; params.append(min(max(int(limit), 1), 1000))
    with _db() as conn:
        return [_incident_dict(row) for row in conn.execute(query, params).fetchall()]


def update_incident(incident_id, actor='analyst', **changes):
    allowed = {'status', 'severity', 'risk_score', 'summary', 'false_positive_reason', 'threat_intel', 'mitre', 'risk_factors', 'entities'}
    changes = {key: value for key, value in changes.items() if key in allowed}
    if not changes:
        return get_incident(incident_id)
    with _db() as conn:
        row = conn.execute('SELECT * FROM incidents WHERE id=?', (incident_id,)).fetchone()
        if not row:
            return None
        updates = []
        params = []
        for key, value in changes.items():
            column = f'{key}_json' if key in {'threat_intel', 'mitre', 'risk_factors', 'entities'} else key
            serialized = json.dumps(value) if column.endswith('_json') else value
            updates.append(f'{column}=?'); params.append(serialized)
            old = row[column]
            conn.execute("INSERT INTO incident_history(incident_id,action,actor,old_value,new_value,created_at) VALUES(?,?,?,?,?,?)",
                         (incident_id, key, actor, str(old), str(serialized), now_ts()))
            if key == 'severity':
                updates.append('severity_override=1')
        updates.append('updated_at=?'); params.extend([now_ts(), incident_id])
        conn.execute(f"UPDATE incidents SET {','.join(updates)} WHERE id=?", params)
        return _incident_dict(conn.execute('SELECT * FROM incidents WHERE id=?', (incident_id,)).fetchone())


def add_incident_note(incident_id, note, author='analyst'):
    note = str(note).strip()
    if not note or len(note) > 4000:
        raise ValueError('Note must contain 1-4000 characters')
    with _db() as conn:
        if not conn.execute('SELECT 1 FROM incidents WHERE id=?', (incident_id,)).fetchone():
            return None
        created = now_ts()
        cursor = conn.execute('INSERT INTO incident_notes(incident_id,author,note,created_at) VALUES(?,?,?,?)',
                              (incident_id, author, note, created))
        conn.execute('INSERT INTO incident_history(incident_id,action,actor,new_value,created_at) VALUES(?,?,?,?,?)',
                     (incident_id, 'note_added', author, note, created))
        conn.execute('UPDATE incidents SET updated_at=? WHERE id=?', (created, incident_id))
        return dict(conn.execute('SELECT * FROM incident_notes WHERE id=?', (cursor.lastrowid,)).fetchone())


def save_analysis(incident_id, result, provider='fallback', alert_id=None, state_hash=''):
    with _db() as conn:
        cursor = conn.execute('''INSERT INTO ai_analyses
                              (incident_id,alert_id,provider,result_json,created_at,state_hash) VALUES(?,?,?,?,?,?)''',
                              (incident_id, alert_id, provider, json.dumps(result), now_ts(), state_hash))
        return _analysis_dict(conn.execute('SELECT * FROM ai_analyses WHERE id=?', (cursor.lastrowid,)).fetchone())


def _analysis_dict(row):
    item = dict(row)
    item['result'] = _json(item.pop('result_json'), {})
    return item


def retention_days():
    raw_days = get_env('RETENTION_DAYS', '0')
    try:
        days = int(raw_days)
    except ValueError as exc:
        raise ValueError('SECVANTA_RETENTION_DAYS must be a non-negative integer') from exc
    if days < 0:
        raise ValueError('SECVANTA_RETENTION_DAYS must be a non-negative integer')
    return days


def _delete_retention_chunks(select_sql, select_params, table, column='id',
                             before_delete=None, chunk_size=_RETENTION_CHUNK_SIZE,
                             stop_event=None):
    deleted = chunks = 0
    while not (stop_event and stop_event.is_set()):
        with _db() as conn:
            ids = [row[0] for row in conn.execute(
                select_sql, (*select_params, chunk_size),
            ).fetchall()]
            if not ids:
                break
            placeholders = ','.join('?' for _ in ids)
            if before_delete:
                before_delete(conn, ids, placeholders)
            cursor = conn.execute(
                f'DELETE FROM {table} WHERE {column} IN ({placeholders})', ids,
            )
            deleted += cursor.rowcount
            chunks += 1
    return deleted, chunks, bool(stop_event and stop_event.is_set())


def run_retention(days=None, *, chunk_size=_RETENTION_CHUNK_SIZE, stop_event=None):
    if days is None:
        days = retention_days()
    if not isinstance(days, int) or isinstance(days, bool) or days < 0:
        raise ValueError('Retention days must be a non-negative integer')
    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or chunk_size < 1:
        raise ValueError('Retention chunk size must be a positive integer')
    counts = {
        'live_ingestion_events': 0, 'resolved_alerts': 0, 'analysis_batches': 0,
        'ml_entity_scores': 0, 'ml_baseline_buckets': 0, 'ml_rule_windows': 0,
    }
    result = {**counts, 'total_deleted': 0, 'chunks': 0, 'cancelled': False}
    if days == 0:
        with _db() as conn:
            last_run = conn.execute(
                "SELECT value FROM meta WHERE key='retention_last_run_at'",
            ).fetchone()
        result['last_run_at'] = last_run['value'] if last_run else None
        return result

    now = datetime.strptime(now_ts(), '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
    cutoff = now - timedelta(days=days)
    cutoff_text = cutoff.strftime('%Y-%m-%d %H:%M:%S')
    cutoff_epoch = calendar.timegm(cutoff.utctimetuple())

    operations = (
        (
            'live_ingestion_events',
            """SELECT id FROM live_ingestion_events
               WHERE created_at<? ORDER BY id LIMIT ?""",
            (cutoff_text,), 'live_ingestion_events',
        ),
        (
            'analysis_batches',
            """SELECT b.id FROM analysis_batches b
               WHERE b.status='completed' AND b.created_at<?
               AND NOT EXISTS (SELECT 1 FROM live_session s WHERE s.batch_id=b.id)
               ORDER BY b.created_at,b.rowid LIMIT ?""",
            (cutoff_text,), 'analysis_batches',
        ),
        (
            'resolved_alerts',
            """SELECT a.id FROM alerts a
               WHERE a.resolved=1 AND a.timestamp<?
               AND NOT EXISTS (
                   SELECT 1 FROM incident_alerts ia JOIN incidents i ON i.id=ia.incident_id
                   WHERE ia.alert_id=a.id AND i.status NOT IN ('Resolved','False Positive')
               )
               ORDER BY a.timestamp,a.id LIMIT ?""",
            (cutoff_text,), 'alerts',
        ),
        (
            'ml_entity_scores',
            """SELECT rowid FROM ml_entity_scores
               WHERE bucket_start<? ORDER BY bucket_start,source,source_ip LIMIT ?""",
            (cutoff_text,), 'ml_entity_scores', 'rowid',
        ),
        (
            'ml_baseline_buckets',
            """SELECT b.rowid FROM ml_baseline_buckets b
               WHERE b.bucket_start<?
               AND (SELECT COUNT(*) FROM ml_baseline_buckets newer
                    WHERE newer.source=b.source AND newer.source_ip=b.source_ip
                    AND newer.bucket_start>b.bucket_start)>=?
               ORDER BY b.bucket_start,b.source,b.source_ip LIMIT ?""",
            (cutoff_epoch, _RETENTION_BASELINE_KEEP), 'ml_baseline_buckets', 'rowid',
        ),
        (
            'ml_rule_windows',
            """SELECT rowid FROM ml_rule_windows
               WHERE end<? ORDER BY end,source_ip,start LIMIT ?""",
            (cutoff_epoch,), 'ml_rule_windows', 'rowid',
        ),
    )
    cancelled = False
    for operation in operations:
        key, select_sql, params, table, *column = operation
        before_delete = None
        if key == 'resolved_alerts':
            def remove_alert_links(conn, ids, placeholders):
                conn.execute(
                    f'DELETE FROM analysis_alerts WHERE alert_id IN ({placeholders})', ids,
                )
                conn.execute(
                    f'DELETE FROM incident_alerts WHERE alert_id IN ({placeholders})', ids,
                )

            before_delete = remove_alert_links
        deleted, chunks, cancelled = _delete_retention_chunks(
            select_sql, params, table, column[0] if column else 'id',
            before_delete=before_delete, chunk_size=chunk_size, stop_event=stop_event,
        )
        counts[key] = deleted
        result['chunks'] += chunks
        if cancelled:
            break

    result.update(counts)
    result['total_deleted'] = sum(counts.values())
    result['cancelled'] = cancelled
    if not cancelled:
        completed_at = now_ts()
        with _db() as conn:
            conn.execute(
                """INSERT INTO meta(key,value) VALUES('retention_last_run_at',?)
                   ON CONFLICT(key) DO UPDATE SET value=excluded.value""",
                (completed_at,),
            )
        result['last_run_at'] = completed_at
    else:
        with _db() as conn:
            last_run = conn.execute(
                "SELECT value FROM meta WHERE key='retention_last_run_at'",
            ).fetchone()
        result['last_run_at'] = last_run['value'] if last_run else None
    return result


def get_retention_status(days=None):
    if days is None:
        days = retention_days()
    with _db() as conn:
        row_counts = {
            table: conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
            for table in _RETENTION_COUNT_TABLES
        }
        last_run = conn.execute(
            "SELECT value FROM meta WHERE key='retention_last_run_at'",
        ).fetchone()
    database_size = 0
    for path in (DB_PATH, f'{DB_PATH}-wal'):
        try:
            database_size += os.path.getsize(path)
        except FileNotFoundError:
            pass
    return {
        'database_size_bytes': database_size,
        'row_counts': row_counts,
        'retention_days': days,
        'last_run_at': last_run['value'] if last_run else None,
    }


def create_webhook_delivery(
    incident_id=None,
    severity=None,
    *,
    is_test=False,
    status='queued',
    status_code=None,
    error_class=None,
    attempt_count=0,
):
    now = datetime.now(timezone.utc).isoformat()
    with _db() as conn:
        cursor = conn.execute(
            """INSERT OR IGNORE INTO webhook_deliveries
               (incident_id, severity, is_test, status, status_code, error_class,
                attempt_count, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                incident_id, severity, int(is_test), status, status_code,
                error_class, attempt_count, now, now,
            ),
        )
        return cursor.lastrowid if cursor.rowcount else None


def update_webhook_delivery(
    delivery_id,
    *,
    status,
    status_code=None,
    error_class=None,
    attempt_count=0,
):
    now = datetime.now(timezone.utc).isoformat()
    with _db() as conn:
        conn.execute(
            """UPDATE webhook_deliveries
               SET status=?, status_code=?, error_class=?, attempt_count=?, updated_at=?
               WHERE id=?""",
            (status, status_code, error_class, attempt_count, now, delivery_id),
        )


def increment_webhook_dropped_counter():
    with _db() as conn:
        conn.execute(
            """INSERT INTO meta(key, value) VALUES ('webhook_dropped_total', '1')
               ON CONFLICT(key) DO UPDATE SET value=CAST(value AS INTEGER) + 1""",
        )


def get_webhook_delivery_status():
    with _db() as conn:
        counts = {
            row['status']: row['count']
            for row in conn.execute(
                'SELECT status, COUNT(*) AS count FROM webhook_deliveries GROUP BY status',
            )
        }
        last = conn.execute(
            """SELECT incident_id, severity, is_test, status, status_code,
                      error_class, attempt_count, updated_at
               FROM webhook_deliveries ORDER BY updated_at DESC, id DESC LIMIT 1""",
        ).fetchone()
        dropped_total = conn.execute(
            "SELECT value FROM meta WHERE key='webhook_dropped_total'",
        ).fetchone()
    last_delivery = dict(last) if last else None
    if last_delivery is not None:
        last_delivery['is_test'] = bool(last_delivery['is_test'])
    return {
        'last_delivery': last_delivery,
        'counters': {
            'sent': counts.get('sent', 0),
            'failed': counts.get('failed', 0),
            'dropped': max(
                counts.get('dropped', 0),
                int(dropped_total['value']) if dropped_total else 0,
            ),
            'queued': counts.get('queued', 0),
        },
    }
