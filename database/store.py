"""SQLite persistence and compatibility data-access functions for SentinelAI."""
import calendar
import json
import os
import sqlite3
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from threading import RLock

from config import settings

DB_PATH = settings.sqlite_file
JSON_PATH = settings.data_file
_init_lock = RLock()
_initialized_paths = set()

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
    confidence TEXT NOT NULL DEFAULT 'MEDIUM', remediation_json TEXT NOT NULL DEFAULT '[]',
    fingerprint TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_alerts_active ON alerts(resolved, severity, timestamp);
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
    provider TEXT NOT NULL, result_json TEXT NOT NULL, created_at TEXT NOT NULL
);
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
        incident_columns = {row['name'] for row in conn.execute('PRAGMA table_info(incidents)')}
        if 'severity_override' not in incident_columns:
            conn.execute('ALTER TABLE incidents ADD COLUMN severity_override INTEGER NOT NULL DEFAULT 0')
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


def _log_dict(row):
    return dict(row)


def _alert_dict(row):
    item = dict(row)
    item['resolved'] = bool(item['resolved'])
    for key in ('evidence', 'affected_ips', 'affected_users', 'affected_paths', 'remediation'):
        item[key] = _json(item.pop(f'{key}_json'), [])
    return item


def add_log(source_ip, event_type, username, status, raw_log='', timestamp=None,
            hostname='', auth_method='', event_action='', method='', path='',
            status_code=None, user_agent='', deduplicate=False):
    timestamp = timestamp or now_ts()
    with _db() as conn:
        if deduplicate:
            row = conn.execute("""SELECT * FROM logs WHERE timestamp=? AND source_ip=? AND event_type=?
                AND username=? AND status=? AND raw_log=? AND method=? AND path=? AND status_code IS ? LIMIT 1""",
                (timestamp, source_ip, event_type, username, status, raw_log, method, path, status_code)).fetchone()
            if row:
                return _log_dict(row), False
        cursor = conn.execute("""INSERT INTO logs
            (timestamp,source_ip,event_type,username,status,raw_log,hostname,auth_method,event_action,method,path,status_code,user_agent)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
            timestamp, source_ip, event_type, username, status, raw_log, hostname,
            auth_method, event_action, method, path, status_code, user_agent,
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


def get_logs_since(minutes, status=None, event_type=None):
    cutoff = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(time.time() - minutes * 60))
    query, params = 'SELECT * FROM logs WHERE timestamp>=?', [cutoff]
    if status:
        query += ' AND status=?'; params.append(status)
    if event_type:
        query += ' AND event_type=?'; params.append(event_type)
    query += ' ORDER BY timestamp,id'
    with _db() as conn:
        return [_log_dict(row) for row in conn.execute(query, params).fetchall()]


def add_alert(alert_type, severity, source_ip, description, mitre_id, mitre_technique,
              tactic='', evidence=None, affected_ips=None, affected_users=None,
              affected_paths=None, confidence='MEDIUM', remediation=None, fingerprint=''):
    values = (now_ts(), alert_type, severity, source_ip, description, mitre_id,
              mitre_technique, tactic, 0, json.dumps(evidence or []),
              json.dumps(affected_ips or []), json.dumps(affected_users or []),
              json.dumps(affected_paths or []), confidence, json.dumps(remediation or []), fingerprint)
    with _db() as conn:
        try:
            cursor = conn.execute("""INSERT INTO alerts
                (timestamp,alert_type,severity,source_ip,description,mitre_id,mitre_technique,tactic,resolved,
                 evidence_json,affected_ips_json,affected_users_json,affected_paths_json,confidence,remediation_json,fingerprint)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", values)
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


def alert_exists_since(alert_type, source_ip, minutes):
    cutoff = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(time.time() - minutes * 60))
    with _db() as conn:
        return conn.execute("""SELECT 1 FROM alerts WHERE alert_type=? AND source_ip=? AND resolved=0
            AND timestamp>=? LIMIT 1""", (alert_type, source_ip, cutoff)).fetchone() is not None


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


def save_analysis(incident_id, result, provider='fallback', alert_id=None):
    with _db() as conn:
        cursor = conn.execute('INSERT INTO ai_analyses(incident_id,alert_id,provider,result_json,created_at) VALUES(?,?,?,?,?)',
                              (incident_id, alert_id, provider, json.dumps(result), now_ts()))
        return _analysis_dict(conn.execute('SELECT * FROM ai_analyses WHERE id=?', (cursor.lastrowid,)).fetchone())


def _analysis_dict(row):
    item = dict(row)
    item['result'] = _json(item.pop('result_json'), {})
    return item
