"""
Detection Engine — 8 attack types with proper MITRE ATT&CK mapping.
All pure Python, no external dependencies.
"""
import hashlib
import json
import re
from urllib.parse import unquote_plus

from config import settings
from database.store import (
    add_log, get_logs_since, add_alert, alert_exists_since,
    alert_exists_fingerprint, _timestamp_epoch,
)

# ── Thresholds ────────────────────────────────────────────────────────────────
BF_THRESHOLD   = 5   # failed logins in window
BF_WINDOW      = 2   # minutes
PS_THRESHOLD   = 10  # port scan events in window
PS_WINDOW      = 1
SQLI_PATTERNS  = ["'", "OR 1=1", "--", "UNION SELECT", "DROP TABLE", "xp_cmdshell", "EXEC(", "CAST("]
XSS_PATTERNS   = ["<script", "javascript:", "onerror=", "onload=", "alert(", "document.cookie"]
EXFIL_BYTES    = 5_000_000  # 5MB in single session = suspicious
PRIV_ESC_CMDS  = ["sudo su", "chmod +s", "chown root", "/etc/sudoers", "passwd root", "visudo"]

# Known malicious IPs (extend from threat feeds in production)
KNOWN_BAD_IPS = {
    "45.33.32.156", "198.51.100.22", "203.0.113.99",
    "91.108.4.0",   "141.98.10.0",  "185.220.101.0",
    "5.188.206.0",  "193.32.162.0", "80.82.77.0",
    "23.129.64.0",  "162.247.74.0", "199.87.154.0",
}

def _unique_event_records(logs):
    """Return stable event records without duplicate ingested lines."""
    unique = {}
    for log in logs:
        evidence = {
            "timestamp": log.get("timestamp", ""),
            "source_ip": log.get("source_ip", ""),
            "hostname": log.get("hostname", ""),
            "event_type": log.get("event_type", ""),
            "username": log.get("username", ""),
            "method": log.get("method", ""),
            "path": log.get("path", ""),
            "status_code": log.get("status_code"),
            "raw_log": log.get("raw_log", ""),
        }
        key = json.dumps(evidence, sort_keys=True)
        unique[key] = evidence
    return [unique[key] for key in sorted(unique)]


def _event_evidence(logs, limit=10):
    """Return a bounded evidence sample without duplicate ingested lines."""
    return _unique_event_records(logs)[:limit]


def _alert(alert_type, severity, ip, description, mitre_id, mitre_technique,
           tactic='', evidence=None, affected_ips=None, affected_users=None,
           affected_paths=None, confidence='MEDIUM', remediation=None, window=None):
    """Create an enriched alert once per evidence set and time window."""
    evidence = evidence or []
    window = window if window is not None else (BF_WINDOW if alert_type == 'brute_force' else 5)
    fingerprint_data = json.dumps(
        [alert_type, ip, evidence or description], sort_keys=True, separators=(',', ':')
    )
    fingerprint = hashlib.sha256(fingerprint_data.encode()).hexdigest()
    if (alert_exists_fingerprint(fingerprint)
            or alert_exists_since(alert_type, ip, window)):
        return None
    return add_alert(
        alert_type, severity, ip, description, mitre_id, mitre_technique, tactic,
        evidence=evidence, affected_ips=affected_ips or [ip],
        affected_users=affected_users, affected_paths=affected_paths,
        confidence=confidence, remediation=remediation, fingerprint=fingerprint,
    )

# ── 1. Brute Force ────────────────────────────────────────────────────────────
def detect_brute_force():
    results = []
    logs = [log for log in get_logs_since(
        settings.ssh_brute_force_window, status='failed'
    ) if log.get('event_type') != 'apache_access']
    # Group by (ip, event_type) — web request errors are not login failures.
    counts = {}
    for log in logs:
        key = (log["source_ip"], log["event_type"])
        counts[key] = counts.get(key, 0) + 1
    for (ip, evt), count in counts.items():
        threshold = settings.ssh_brute_force_threshold
        if count >= threshold:
            sev = 'CRITICAL' if count >= threshold * 2 else 'HIGH'
            matching = [log for log in logs if log['source_ip'] == ip and log['event_type'] == evt]
            a = _alert('brute_force', sev, ip,
                f'Brute force on {evt}: {count} failed attempts in {settings.ssh_brute_force_window}min from {ip}',
                'T1110', 'Brute Force', 'Credential Access',
                evidence=_event_evidence(matching), affected_users=sorted({l['username'] for l in matching}),
                confidence='HIGH', remediation=['Rate-limit SSH authentication', 'Block or investigate the source IP', 'Require MFA and review targeted accounts'],
                window=settings.ssh_brute_force_window)
            if a: results.append(a)
    return results

# ── 2. Port Scan ──────────────────────────────────────────────────────────────
def detect_port_scan():
    results = []
    logs = get_logs_since(PS_WINDOW, event_type='port_scan')
    counts = {}
    for log in logs:
        counts[log["source_ip"]] = counts.get(log["source_ip"], 0) + 1
    for ip, count in counts.items():
        if count >= PS_THRESHOLD:
            sev = 'HIGH' if count >= 30 else 'MEDIUM'
            a = _alert('port_scan', sev, ip,
                f'Port scan from {ip}: {count} ports probed in {PS_WINDOW}min',
                'T1046', 'Network Service Discovery', 'Discovery')
            if a: results.append(a)
    return results

# ── 3. Malware IOC ────────────────────────────────────────────────────────────
def detect_malware_ioc(extra_ips=None):
    results = []
    bad = KNOWN_BAD_IPS | set(extra_ips or [])
    logs = get_logs_since(5)
    seen = set()
    for log in logs:
        ip = log["source_ip"]
        if ip in bad and ip not in seen:
            seen.add(ip)
            a = _alert('malware_ioc', 'CRITICAL', ip,
                f'Known C2/malware IP {ip} in traffic — matches IOC database',
                'T1071', 'Application Layer Protocol', 'Command and Control')
            if a: results.append(a)
    return results

# ── 4. SQL Injection ──────────────────────────────────────────────────────────
def detect_sql_injection():
    results = []
    logs = get_logs_since(5, event_type='web_request')
    for log in logs:
        raw = log.get("raw_log", "").upper()
        hits = [p for p in SQLI_PATTERNS if p.upper() in raw]
        if hits:
            a = _alert('sql_injection', 'HIGH', log["source_ip"],
                f'SQL injection attempt from {log["source_ip"]}: patterns [{", ".join(hits[:3])}] in request',
                'T1190', 'Exploit Public-Facing Application', 'Initial Access')
            if a: results.append(a)
    return results

# ── 5. XSS ───────────────────────────────────────────────────────────────────
def detect_xss():
    results = []
    logs = get_logs_since(5, event_type='web_request')
    for log in logs:
        raw = log.get("raw_log", "").lower()
        hits = [p for p in XSS_PATTERNS if p.lower() in raw]
        if hits:
            a = _alert('xss_attempt', 'MEDIUM', log["source_ip"],
                f'XSS attempt from {log["source_ip"]}: patterns [{", ".join(hits[:3])}] detected in payload',
                'T1059.007', 'JavaScript Execution', 'Execution')
            if a: results.append(a)
    return results

# ── 6. Privilege Escalation ───────────────────────────────────────────────────
def detect_privilege_escalation():
    results = []
    logs = get_logs_since(5, event_type='sudo_attempt')
    for log in logs:
        raw = log.get("raw_log", "")
        hits = [c for c in PRIV_ESC_CMDS if c in raw]
        if hits:
            a = _alert('privilege_escalation', 'CRITICAL', log["source_ip"],
                f'Privilege escalation from {log["source_ip"]} (user: {log["username"]}): cmd [{hits[0]}]',
                'T1548', 'Abuse Elevation Control Mechanism', 'Privilege Escalation')
            if a: results.append(a)
    return results

# ── 7. Lateral Movement ───────────────────────────────────────────────────────
def detect_lateral_movement():
    """Detect one IP successfully logging into many different usernames."""
    results = []
    logs = [log for log in get_logs_since(
        settings.ssh_multi_activity_window, status='success', event_type='ssh_login'
    ) if log.get('username') not in ('', '-')]
    # IP → set of unique usernames it logged into
    ip_users = {}
    for log in logs:
        ip = log["source_ip"]
        if ip not in ip_users:
            ip_users[ip] = set()
        ip_users[ip].add(log["username"])
    for ip, users in ip_users.items():
        if len(users) >= settings.ssh_multi_account_threshold:
            matching = [log for log in logs if log['source_ip'] == ip]
            a = _alert('lateral_movement', 'HIGH', ip,
                f'Lateral movement detected: {ip} accessed {len(users)} accounts {sorted(users)[:5]} in {settings.ssh_multi_activity_window}min',
                'T1021', 'Remote Services', 'Lateral Movement',
                evidence=_event_evidence(matching), affected_users=sorted(users),
                confidence='MEDIUM', remediation=['Validate each successful session', 'Disable unauthorized accounts', 'Review SSH keys and source-host access'],
                window=settings.ssh_multi_activity_window)
            if a: results.append(a)
    return results

# ── 8. Data Exfiltration ──────────────────────────────────────────────────────
def detect_data_exfiltration():
    """Detect high outbound data volume from a single source IP."""
    results = []
    logs = get_logs_since(10, event_type='data_transfer')
    ip_bytes = {}
    for log in logs:
        ip = log["source_ip"]
        try:
            # raw_log format: "... bytes=12345 ..."
            raw = log.get("raw_log", "")
            bstr = [p for p in raw.split() if p.startswith("bytes=")]
            if bstr:
                nb = int(bstr[0].split("=")[1])
                ip_bytes[ip] = ip_bytes.get(ip, 0) + nb
        except Exception:
            pass
    for ip, total in ip_bytes.items():
        if total >= EXFIL_BYTES:
            mb = total // 1_000_000
            a = _alert('data_exfiltration', 'CRITICAL', ip,
                f'Data exfiltration suspected: {ip} transferred {mb}MB outbound in 10min',
                'T1041', 'Exfiltration Over C2 Channel', 'Exfiltration')
            if a: results.append(a)
    return results


def detect_ssh_password_spraying():
    logs = get_logs_since(settings.ssh_password_spray_window, status='failed', event_type='ssh_login')
    by_ip = {}
    for log in logs:
        by_ip.setdefault(log['source_ip'], []).append(log)
    results = []
    for ip, events in by_ip.items():
        users = sorted({log['username'] for log in events if log.get('username') not in ('', '-')})
        if len(users) < settings.ssh_password_spray_threshold:
            continue
        results.append(_alert(
            'ssh_password_spraying', 'HIGH', ip,
            f'Password spraying from {ip}: failed authentication against {len(users)} accounts',
            'T1110.003', 'Password Spraying', 'Credential Access',
            evidence=_event_evidence(events), affected_users=users,
            confidence='HIGH', remediation=['Temporarily block or rate-limit the source IP', 'Review targeted accounts for successful logins', 'Require MFA and reset exposed credentials'],
            window=settings.ssh_password_spray_window,
        ))
    return [alert for alert in results if alert]


def detect_ssh_invalid_user_abuse():
    logs = get_logs_since(settings.ssh_invalid_user_window, status='failed', event_type='ssh_login')
    by_ip = {}
    for log in logs:
        is_invalid = log.get('event_action') == 'invalid_user' or 'invalid user' in log.get('raw_log', '').lower()
        if is_invalid:
            by_ip.setdefault(log['source_ip'], []).append(log)
    results = []
    for ip, events in by_ip.items():
        evidence = _event_evidence(events)
        unique_attempts = len(_unique_event_records(events))
        if unique_attempts < settings.ssh_invalid_user_threshold:
            continue
        users = sorted({log['username'] for log in events if log.get('username') not in ('', '-')})
        alert = _alert(
            'ssh_invalid_user_abuse', 'HIGH', ip,
            f'Invalid-user abuse from {ip}: {unique_attempts} attempts against {len(users)} nonexistent account names',
            'T1087', 'Account Discovery', 'Discovery',
            evidence=evidence, affected_users=users, confidence='HIGH',
            remediation=['Block or rate-limit repeated invalid-user attempts', 'Check for follow-up valid-account authentication', 'Review SSH exposure and authentication policy'],
            window=settings.ssh_invalid_user_window,
        )
        if alert:
            results.append(alert)
    return results


def detect_ssh_success_after_failures():
    logs = get_logs_since(settings.ssh_success_failure_window, event_type='ssh_login')
    by_account = {}
    for log in logs:
        by_account.setdefault((log['source_ip'], log.get('username', '-')), []).append(log)
    results = []
    for (ip, username), events in by_account.items():
        events.sort(key=lambda log: (_timestamp_epoch(log['timestamp']), log['id']))
        failures = []
        for event in events:
            if event['status'] == 'failed':
                failures.append(event)
                continue
            if event['status'] != 'success' or len(failures) < settings.ssh_success_failure_threshold:
                continue
            evidence = _event_evidence(failures[-settings.ssh_success_failure_threshold:] + [event])
            alert = _alert(
                'ssh_success_after_failures', 'CRITICAL', ip,
                f'Successful SSH login for {username} from {ip} followed {len(failures)} recent failures',
                'T1110.001', 'Password Guessing', 'Credential Access',
                evidence=evidence, affected_users=[username], confidence='HIGH',
                remediation=['Verify the successful login with the account owner', 'Contain the source host if unauthorized', 'Rotate credentials and inspect session activity'],
                window=settings.ssh_success_failure_window,
            )
            if alert:
                results.append(alert)
            break
    return results


def detect_ssh_multi_ip_activity():
    logs = [log for log in get_logs_since(
        settings.ssh_multi_activity_window, status='success'
    ) if log.get('event_type') != 'apache_access']
    by_user = {}
    for log in logs:
        username = log.get('username', '-')
        if username not in ('', '-'):
            by_user.setdefault(username, []).append(log)
    results = []
    for username, events in by_user.items():
        ips = sorted({log['source_ip'] for log in events})
        if len(ips) < settings.ssh_multi_ip_threshold:
            continue
        alert = _alert(
            'ssh_multi_ip_activity', 'HIGH', ','.join(ips),
            f'SSH account {username} authenticated successfully from {len(ips)} IPs within {settings.ssh_multi_activity_window} minutes',
            'T1078', 'Valid Accounts', 'Initial Access',
            evidence=_event_evidence(events), affected_ips=ips, affected_users=[username],
            confidence='MEDIUM', remediation=['Confirm the account owner and expected source hosts', 'Revoke unknown sessions and rotate credentials', 'Review MFA and SSH key usage'],
            window=settings.ssh_multi_activity_window,
        )
        if alert:
            results.append(alert)
    return results


def _apache_logs(minutes=5):
    return get_logs_since(minutes, event_type='apache_access')


def _detect_apache_signatures(alert_type, patterns, severity, mitre_id, technique, tactic, remediation):
    by_ip = {}
    for log in _apache_logs(settings.apache_signature_window):
        decoded_path = unquote_plus(log.get('path', '')).lower()
        hits = [pattern for pattern in patterns if re.search(pattern, decoded_path, re.IGNORECASE)]
        if hits:
            item = by_ip.setdefault(log['source_ip'], {'logs': [], 'hits': set()})
            item['logs'].append(log)
            item['hits'].update(hits)
    results = []
    for ip, item in by_ip.items():
        paths = sorted({log.get('path', '') for log in item['logs']})
        alert = _alert(
            alert_type, severity, ip,
            f'{alert_type.replace("_", " ").title()} indicators from {ip}: {", ".join(paths[:5])}',
            mitre_id, technique, tactic, evidence=_event_evidence(item['logs']),
            affected_paths=paths, confidence='HIGH', remediation=remediation,
            window=settings.apache_signature_window,
        )
        if alert:
            results.append(alert)
    return results


def detect_apache_sql_injection():
    return _detect_apache_signatures(
        'apache_sql_injection',
        [r'union\s+select', r"(?:'|%27)\s*(?:or|and)\b", r'\bselect\b.{0,50}\bfrom\b',
         r'\b(?:drop|insert|update|delete)\s+(?:table|into)\b', r'(?:sleep|benchmark)\s*\('],
        'HIGH', 'T1190', 'Exploit Public-Facing Application', 'Initial Access',
        ['Block the request at the WAF', 'Review application and database logs', 'Use parameterized queries and validate inputs'],
    )


def detect_apache_xss():
    return _detect_apache_signatures(
        'apache_xss',
        [r'<\s*script', r'javascript\s*:', r'on(?:error|load)\s*=', r'alert\s*\(', r'<\s*(?:svg|img)'],
        'MEDIUM', 'T1059.007', 'JavaScript Execution', 'Execution',
        ['Apply context-aware output encoding', 'Review the affected endpoint and input', 'Add or verify a restrictive Content Security Policy'],
    )


def detect_apache_traversal_lfi():
    return _detect_apache_signatures(
        'apache_traversal_lfi',
        [r'\.\./', r'%2e%2e(?:/|%2f)', r'/etc/passwd', r'/proc/self', r'php://filter', r'file://'],
        'HIGH', 'T1190', 'Exploit Public-Facing Application', 'Initial Access',
        ['Block the source at the edge or WAF', 'Restrict file access to approved directories', 'Review application file-read and error logs'],
    )


def detect_apache_sensitive_path_probing():
    sensitive = (r'(^|/)\.env(?:$|/|\?)', r'(^|/)\.git(?:$|/|\?)', r'/wp-admin(?:/|$)',
                 r'/phpmyadmin(?:/|$)', r'/server-status(?:$|\?)', r'/backup(?:/|$)',
                 r'/config(?:\.php|/|$)', r'/admin(?:/|$)')
    by_ip = {}
    for log in _apache_logs(settings.apache_sensitive_path_window):
        path = unquote_plus(log.get('path', '')).lower()
        if any(re.search(pattern, path) for pattern in sensitive):
            by_ip.setdefault(log['source_ip'], []).append(log)
    results = []
    for ip, events in by_ip.items():
        paths = sorted({log.get('path', '') for log in events})
        if len(_unique_event_records(events)) < settings.apache_sensitive_path_threshold:
            continue
        alert = _alert(
            'apache_sensitive_path_probing', 'HIGH', ip,
            f'{len(events)} probes for sensitive paths from {ip}: {", ".join(paths[:5])}',
            'T1595.003', 'Wordlist Scanning', 'Reconnaissance',
            evidence=_event_evidence(events), affected_paths=paths, confidence='HIGH',
            remediation=['Block or rate-limit the source IP', 'Verify sensitive files are not web-accessible', 'Review server configuration and access logs'],
            window=settings.apache_sensitive_path_window,
        )
        if alert:
            results.append(alert)
    return results


def detect_apache_suspicious_methods():
    suspicious = {'TRACE', 'TRACK', 'DEBUG', 'CONNECT'}
    by_ip = {}
    for log in _apache_logs(settings.apache_activity_window):
        if log.get('method', '').upper() in suspicious:
            by_ip.setdefault(log['source_ip'], []).append(log)
    results = []
    for ip, events in by_ip.items():
        if len(_unique_event_records(events)) < settings.apache_suspicious_method_threshold:
            continue
        methods = sorted({log.get('method', '').upper() for log in events})
        alert = _alert(
            'apache_suspicious_method', 'MEDIUM', ip,
            f'Suspicious HTTP methods {methods} used by {ip}',
            'T1595', 'Active Scanning', 'Reconnaissance',
            evidence=_event_evidence(events), affected_paths=sorted({log.get('path', '') for log in events}),
            confidence='MEDIUM', remediation=['Disable unused HTTP methods', 'Review reverse-proxy and web-server method policies', 'Investigate the requesting host'],
            window=settings.apache_activity_window,
        )
        if alert:
            results.append(alert)
    return results


def detect_apache_404_bursts():
    logs = _apache_logs(settings.apache_activity_window)
    by_ip = {}
    for log in logs:
        if log.get('status_code') == 404:
            by_ip.setdefault(log['source_ip'], []).append(log)
    results = []
    for ip, events in by_ip.items():
        if len(_unique_event_records(events)) < settings.apache_404_threshold:
            continue
        paths = sorted({log.get('path', '') for log in events})
        alert = _alert(
            'apache_404_burst', 'MEDIUM', ip,
            f'{len(events)} HTTP 404 responses from {ip} across {len(paths)} paths in {settings.apache_activity_window} minute(s)',
            'T1595.003', 'Wordlist Scanning', 'Reconnaissance',
            evidence=_event_evidence(events), affected_paths=paths, confidence='MEDIUM',
            remediation=['Rate-limit repeated not-found requests', 'Review requested paths for exposed or misconfigured routes', 'Block the source if activity is unauthorized'],
            window=settings.apache_activity_window,
        )
        if alert:
            results.append(alert)
    return results


def detect_apache_abnormal_activity():
    logs = _apache_logs(settings.apache_activity_window)
    by_ip = {}
    for log in logs:
        by_ip.setdefault(log['source_ip'], []).append(log)
    results = []
    for ip, events in by_ip.items():
        unique_event_count = len(_unique_event_records(events))
        errors = [log for log in events if (log.get('status_code') or 0) >= 500]
        if unique_event_count >= settings.apache_request_threshold:
            alert = _alert(
                'apache_request_burst', 'HIGH', ip,
            f'{unique_event_count} Apache requests from {ip} in {settings.apache_activity_window} minute(s)',
                'T1498', 'Network Denial of Service', 'Impact',
                evidence=_event_evidence(events), affected_paths=sorted({log.get('path', '') for log in events}),
                confidence='MEDIUM', remediation=['Apply request rate limits', 'Check upstream capacity and server resource usage', 'Block abusive traffic at the reverse proxy'],
                window=settings.apache_activity_window,
            )
            if alert:
                results.append(alert)
        unique_error_count = len(_unique_event_records(errors))
        unique_errors = _event_evidence(errors)
        if unique_error_count >= settings.apache_error_threshold:
            alert = _alert(
                'apache_server_error_burst', 'HIGH', ip,
            f'{unique_error_count} HTTP 5xx responses from {ip} in {settings.apache_activity_window} minute(s)',
                'T1499', 'Endpoint Denial of Service', 'Impact',
                evidence=unique_errors, affected_paths=sorted({log.get('path', '') for log in errors}),
                confidence='MEDIUM', remediation=['Investigate application and upstream errors', 'Check service health and resource saturation', 'Mitigate repeated requests if traffic is abusive'],
                window=settings.apache_activity_window,
            )
            if alert:
                results.append(alert)
    return results

# ── Run All ───────────────────────────────────────────────────────────────────
def run_all():
    alerts = []
    for fn in [detect_brute_force, detect_port_scan, detect_malware_ioc,
               detect_sql_injection, detect_xss, detect_privilege_escalation,
               detect_lateral_movement, detect_data_exfiltration,
               detect_ssh_password_spraying, detect_ssh_invalid_user_abuse,
               detect_ssh_success_after_failures, detect_ssh_multi_ip_activity,
               detect_apache_sql_injection, detect_apache_xss,
               detect_apache_traversal_lfi, detect_apache_sensitive_path_probing,
               detect_apache_suspicious_methods, detect_apache_404_bursts,
               detect_apache_abnormal_activity]:
        try:
            alerts.extend(fn() or [])
        except Exception as e:
            print(f"[detection] {fn.__name__} error: {e}")
    return alerts

# ── Run Force (simulation — always creates alert, bypasses dedup) ─────────────
def run_all_force(attack_type=None):
    """Used by simulator — skips dedup so every simulation shows an alert."""
    from database.store import add_alert
    import time

    # Map attack type to alert params
    FORCE_MAP = {
        'brute_force':         ('brute_force',        'HIGH',     'T1110', 'Brute Force',                  'Credential Access'),
        'port_scan':           ('port_scan',           'MEDIUM',   'T1046', 'Network Service Discovery',    'Discovery'),
        'malware':             ('malware_ioc',         'CRITICAL', 'T1071', 'Application Layer Protocol',  'Command and Control'),
        'sql_injection':       ('sql_injection',       'HIGH',     'T1190', 'Exploit Public-Facing App',    'Initial Access'),
        'xss':                 ('xss_attempt',         'MEDIUM',   'T1059.007', 'JavaScript Execution',    'Execution'),
        'privilege_escalation':('privilege_escalation','CRITICAL', 'T1548', 'Abuse Elevation Control',     'Privilege Escalation'),
        'lateral_movement':    ('lateral_movement',    'HIGH',     'T1021', 'Remote Services',             'Lateral Movement'),
        'data_exfiltration':   ('data_exfiltration',   'CRITICAL', 'T1041', 'Exfiltration Over C2 Channel','Exfiltration'),
    }

    from database.store import get_logs_since
    logs = get_logs_since(2)
    ip = logs[-1]['source_ip'] if logs else '10.0.0.44'

    created = []
    targets = [attack_type] if attack_type and attack_type != 'mixed' else list(FORCE_MAP.keys())

    for t in targets:
        if t not in FORCE_MAP:
            continue
        atype, sev, mid, mtech, tactic = FORCE_MAP[t]
        desc_map = {
            'brute_force':          f'[SIM] Brute force: multiple failed logins from {ip}',
            'port_scan':            f'[SIM] Port scan: {ip} probed 20 ports',
            'malware':              f'[SIM] Malware C2 beacon detected from {ip}',
            'sql_injection':        f'[SIM] SQL injection payload in request from {ip}',
            'xss':                  f'[SIM] XSS payload detected in request from {ip}',
            'privilege_escalation': f'[SIM] Privilege escalation attempt by user on {ip}',
            'lateral_movement':     f'[SIM] Lateral movement: {ip} accessed 4 accounts',
            'data_exfiltration':    f'[SIM] Data exfiltration: {ip} sent 7MB outbound',
        }
        a = add_alert(atype, sev, ip, desc_map.get(t, f'[SIM] {t} from {ip}'), mid, mtech, tactic)
        created.append(a)

    return created
