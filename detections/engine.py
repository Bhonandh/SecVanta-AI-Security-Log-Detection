"""
Rule-based detections for normalized logs and simulator events.
"""
import hashlib
import ipaddress
import json
import logging
import re
from urllib.parse import unquote_plus

from config import KNOWN_BAD_IPS, get_env, settings
from detections.structured import structured_matches, structured_event_data
from detections.prompt_injection import enabled as prompt_injection_enabled, matches_event
from database.store import (
    add_log, get_logs_since, add_alert, alert_exists_since,
    alert_exists_fingerprint, get_latest_log_timestamp, _timestamp_epoch,
    current_analysis_window, is_new_batch_evidence, get_event_line_metadata,
    get_prompt_injection_alert, update_prompt_injection_alert,
)

logger = logging.getLogger(__name__)

# ── Thresholds ────────────────────────────────────────────────────────────────
BF_THRESHOLD   = 5   # failed logins in window
BF_WINDOW      = 2   # minutes
PS_THRESHOLD   = 10  # port scan events in window
PS_WINDOW      = 1
SQLI_PATTERNS = [
    r'union\s+select', r"(?:'|%27)\s*(?:or|and)\b",
    r'\b(?:drop|insert|update|delete)\s+(?:table|into)\b', r'(?:sleep|benchmark)\s*\(',
]
XSS_PATTERNS = [
    r'<\s*script', r'javascript\s*:', r'on(?:error|load)\s*=', r'alert\s*\(',
    r'<\s*(?:svg|img)',
]
EXFIL_BYTES    = 5_000_000  # 5MB in single session = suspicious
PRIV_ESC_CMDS  = ["sudo su", "chmod +s", "chown root", "/etc/sudoers", "passwd root", "visudo"]

def _unique_event_records(logs):
    """Return stable event records without duplicate ingested lines."""
    unique = {}
    line_metadata = get_event_line_metadata([log.get('id') for log in logs])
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
        if current_analysis_window():
            if log.get('id') is not None:
                evidence['event_id'] = log['id']
            evidence['source_batch_id'] = log.get('origin_batch_id')
            provenance = line_metadata.get(log.get('id'), {})
            if provenance.get('line_number') is not None:
                evidence['line_number'] = provenance['line_number']
            if provenance.get('source'):
                evidence['source'] = provenance['source']
            if provenance.get('file_path') is not None:
                evidence['file_path'] = provenance['file_path']
                evidence['file_line_number'] = provenance['file_line_number']
            key = (key, log.get('id') or 0)
        unique[key] = evidence
    return [unique[key] for key in sorted(unique)]


def _event_evidence(logs, limit=10):
    """Return a bounded evidence sample without duplicate ingested lines."""
    evidence = _unique_event_records(logs)
    return evidence if current_analysis_window() else evidence[:limit]


def _alert(alert_type, severity, ip, description, mitre_id, mitre_technique,
           tactic='', evidence=None, affected_ips=None, affected_users=None,
           affected_paths=None, confidence='MEDIUM', remediation=None, window=None,
           affected_hosts=None, affected_domains=None, cooldown_event_type=None):
    """Create an enriched alert once per evidence set and time window."""
    evidence = evidence or []
    if not is_new_batch_evidence(evidence):
        return None
    window = window if window is not None else (BF_WINDOW if alert_type == 'brute_force' else 5)
    fingerprint_evidence = [
        {key: value for key, value in item.items()
         if key not in ('event_id', 'source_batch_id', 'line_number', 'source', 'file_path', 'file_line_number')}
        for item in evidence[:10]
    ]
    fingerprint_data = json.dumps(
        [alert_type, ip, fingerprint_evidence or description], sort_keys=True, separators=(',', ':')
    )
    fingerprint = hashlib.sha256(fingerprint_data.encode()).hexdigest()
    event_timestamps = [
        item.get('timestamp') for item in evidence
        if isinstance(item, dict) and item.get('timestamp')
    ]
    reference_time = max(event_timestamps) if event_timestamps else get_latest_log_timestamp()
    if (alert_exists_fingerprint(fingerprint)
            or alert_exists_since(alert_type, ip, window, reference_time=reference_time,
                                  event_type=cooldown_event_type)):
        return None
    return add_alert(
        alert_type, severity, ip, description, mitre_id, mitre_technique, tactic,
        evidence=evidence, affected_ips=affected_ips or [ip],
        affected_users=affected_users, affected_paths=affected_paths,
        confidence=confidence, remediation=remediation, fingerprint=fingerprint,
        event_timestamp=reference_time, affected_hosts=affected_hosts,
        affected_domains=affected_domains,
    )

# ── 1. Brute Force ────────────────────────────────────────────────────────────
def detect_brute_force():
    results = []
    logs = [log for log in get_logs_since(
        settings.ssh_brute_force_window, status='failed'
    ) if log.get('event_type') not in ('apache_access', 'edr', 'dns', 'dhcp', 'sqlserver_audit', 'postgresql_audit')]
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
    by_ip = {}
    for log in logs:
        by_ip.setdefault(log["source_ip"], []).append(log)
    for ip, events in by_ip.items():
        count = len(events)
        if count >= PS_THRESHOLD:
            sev = 'HIGH' if count >= 30 else 'MEDIUM'
            a = _alert('port_scan', sev, ip,
                f'Port scan from {ip}: {count} ports probed in {PS_WINDOW}min',
                'T1046', 'Network Service Discovery', 'Discovery',
                evidence=_event_evidence(events), confidence='HIGH',
                remediation=['Review the source and targeted services', 'Rate-limit or block unauthorized scanning'],
                window=PS_WINDOW)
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
            a = _alert('malware_ioc', 'HIGH', ip,
                f'IP {ip} matches a configured indicator list',
                'T1071', 'Application Layer Protocol', 'Command and Control',
                evidence=_event_evidence([log]), confidence='HIGH',
                remediation=['Validate the indicator and traffic context', 'Contain the host if malicious activity is confirmed'])
            if a:
                results.append(a)
                seen.add(ip)
    return results

# ── 4. SQL Injection ──────────────────────────────────────────────────────────
def detect_sql_injection():
    results = []
    logs = get_logs_since(5, event_type='web_request')
    for log in logs:
        raw = unquote_plus(log.get("raw_log", ""))
        hits = [p for p in SQLI_PATTERNS if re.search(p, raw, re.IGNORECASE)]
        if hits:
            a = _alert('sql_injection', 'HIGH', log["source_ip"],
                f'SQL injection attempt from {log["source_ip"]}: patterns [{", ".join(hits[:3])}] in request',
                'T1190', 'Exploit Public-Facing Application', 'Initial Access',
                evidence=_event_evidence([log]), confidence='HIGH',
                remediation=['Review the request and application logs', 'Use parameterized queries and restrict abusive traffic'])
            if a: results.append(a)
    return results

# ── 5. XSS ───────────────────────────────────────────────────────────────────
def detect_xss():
    results = []
    logs = get_logs_since(5, event_type='web_request')
    for log in logs:
        raw = unquote_plus(log.get("raw_log", ""))
        hits = [p for p in XSS_PATTERNS if re.search(p, raw, re.IGNORECASE)]
        if hits:
            a = _alert('xss_attempt', 'MEDIUM', log["source_ip"],
                f'XSS attempt from {log["source_ip"]}: patterns [{", ".join(hits[:3])}] detected in payload',
                'T1059.007', 'JavaScript Execution', 'Execution',
                evidence=_event_evidence([log]), confidence='HIGH',
                remediation=['Review the affected endpoint and input', 'Apply context-aware output encoding'])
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
                'T1548', 'Abuse Elevation Control Mechanism', 'Privilege Escalation',
                evidence=_event_evidence([log]), confidence='HIGH',
                remediation=['Verify the command and account authorization', 'Revoke unauthorized access and inspect host activity'])
            if a: results.append(a)
    return results

# ── 7. Multi-account SSH activity ────────────────────────────────────────────
def detect_lateral_movement():
    """Detect one IP successfully logging into many different usernames."""
    results = []
    trusted = _trusted_sources()
    logs = [log for log in get_logs_since(
        settings.ssh_multi_activity_window, status='success', event_type='ssh_login'
    ) if log.get('username') not in ('', '-')
        and not _is_trusted_source(log.get('source_ip'), trusted)
        and not any(method in log.get('auth_method', '').lower() for method in ('publickey', 'certificate'))]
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
            a = _alert('lateral_movement', 'MEDIUM', ip,
                f'Multiple accounts accessed from one source: {ip} accessed {len(users)} accounts {sorted(users)[:5]} in {settings.ssh_multi_activity_window}min',
                'T1078', 'Valid Accounts', 'Initial Access',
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
    ip_events = {}
    for log in logs:
        ip = log["source_ip"]
        try:
            # raw_log format: "... bytes=12345 ..."
            raw = log.get("raw_log", "")
            bstr = [p for p in raw.split() if p.startswith("bytes=")]
            if bstr:
                nb = int(bstr[0].split("=")[1])
                ip_events.setdefault(ip, []).append((log, nb))
        except Exception as exc:
            logger.warning("Ignoring malformed transfer byte count (%s)", type(exc).__name__)
    for ip, events in ip_events.items():
        total = sum(nb for _, nb in events)
        if total >= EXFIL_BYTES:
            mb = total // 1_000_000
            a = _alert('data_exfiltration', 'CRITICAL', ip,
                f'Data exfiltration suspected: {ip} transferred {mb}MB outbound in 10min',
                'T1041', 'Exfiltration Over C2 Channel', 'Exfiltration',
                evidence=_event_evidence([log for log, _ in events]), confidence='HIGH',
                remediation=['Validate the transfer destination and business purpose', 'Contain unauthorized transfers and preserve relevant logs'],
                window=10)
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


def _trusted_sources():
    networks = []
    for value in get_env('TRUSTED_SOURCES').split(','):
        if value.strip():
            try:
                networks.append(ipaddress.ip_network(value.strip(), strict=False))
            except ValueError:
                logger.warning('Ignoring invalid trusted source: %s', value.strip())
    return networks


def _is_trusted_source(source, networks):
    try:
        address = ipaddress.ip_address(source)
    except ValueError:
        return False
    return any(address in network for network in networks)


def detect_ssh_multi_ip_activity():
    trusted = _trusted_sources()
    logs = [log for log in get_logs_since(settings.ssh_multi_activity_window, status='success', event_type='ssh_login')
            if not _is_trusted_source(log.get('source_ip'), trusted)]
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
        'apache_sql_injection', SQLI_PATTERNS,
        'HIGH', 'T1190', 'Exploit Public-Facing Application', 'Initial Access',
        ['Block the request at the WAF', 'Review application and database logs', 'Use parameterized queries and validate inputs'],
    )


def detect_apache_xss():
    return _detect_apache_signatures(
        'apache_xss', XSS_PATTERNS,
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
        status = log.get('status_code') or 0
        redirect = log.get('redirect_location', '')
        if not redirect:
            match = re.search(r'(?:^|[\r\n])location\s*[:=]\s*([^\s"\']+)', log.get('raw_log', ''), re.IGNORECASE)
            redirect = match.group(1) if match else ''
        if status not in (401, 403, 404) and not (300 <= status < 400 and re.search(r'login|sign.?in', redirect, re.IGNORECASE)):
            continue
        hits = {pattern for pattern in sensitive if re.search(pattern, path)}
        if hits:
            by_ip.setdefault(log['source_ip'], []).append(log)
    results = []
    for ip, events in by_ip.items():
        paths = sorted({log.get('path', '') for log in events})
        normalized_paths = {unquote_plus(path).lower().split('?', 1)[0].rstrip('/') for path in paths}
        independent_paths = {path for path in normalized_paths
                             if not any(other != path and other.startswith(path) for other in normalized_paths)}
        threshold = max(3, settings.apache_sensitive_path_threshold)
        if len(independent_paths) < threshold:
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
                'apache_request_burst', 'MEDIUM', ip,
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

_STRUCTURED_RULES = {
    'edr': {
        'malware': ('edr_malware', 'CRITICAL', 'T1204.002', 'Malicious File', 'Execution', 'HIGH'),
        'ransomware': ('edr_ransomware', 'CRITICAL', 'T1490', 'Inhibit System Recovery', 'Impact', 'HIGH'),
        'suspicious_process': ('edr_suspicious_process', 'HIGH', 'T1003', 'OS Credential Dumping', 'Credential Access', 'MEDIUM'),
        'encoded_powershell': ('edr_powershell', 'HIGH', 'T1059.001', 'PowerShell', 'Execution', 'HIGH'),
        'powershell_bypass': ('edr_powershell', 'HIGH', 'T1059.001', 'PowerShell', 'Execution', 'MEDIUM'),
        'office_powershell': ('edr_powershell', 'HIGH', 'T1059.001', 'PowerShell', 'Execution', 'MEDIUM'),
        'malicious_command': ('edr_suspicious_command', 'HIGH', 'T1059', 'Command and Scripting Interpreter', 'Execution', 'MEDIUM'),
        'unauthorized_remote_tool': ('edr_remote_tool', 'HIGH', 'T1219', 'Remote Access Software', 'Command and Control', 'HIGH'),
        'process_injection': ('edr_process_injection', 'HIGH', 'T1055', 'Process Injection', 'Defense Evasion', 'HIGH'),
        'persistence': ('edr_persistence', 'HIGH', 'T1547.001', 'Registry Run Keys / Startup Folder', 'Persistence', 'HIGH'),
        'privilege_escalation': ('edr_privilege_escalation', 'HIGH', 'T1548', 'Abuse Elevation Control Mechanism', 'Privilege Escalation', 'HIGH'),
        'endpoint_isolation': ('edr_isolation', 'MEDIUM', '', '', '', 'HIGH'),
    },
    'dns': {
        'suspicious_domain': ('dns_suspicious_domain', 'HIGH', 'T1071.004', 'DNS', 'Command and Control', 'MEDIUM'),
        'tunneling': ('dns_tunneling', 'HIGH', 'T1071.004', 'DNS', 'Command and Control', 'HIGH'),
        'dga': ('dns_dga', 'HIGH', 'T1568.002', 'Domain Generation Algorithms', 'Command and Control', 'MEDIUM'),
        'query_volume': ('dns_query_volume', 'MEDIUM', 'T1071.004', 'DNS', 'Command and Control', 'MEDIUM'),
        'txt_burst': ('dns_txt_query_burst', 'MEDIUM', 'T1071.004', 'DNS', 'Command and Control', 'MEDIUM'),
        'nxdomain_burst': ('dns_nxdomain_burst', 'MEDIUM', 'T1568.002', 'Domain Generation Algorithms', 'Command and Control', 'MEDIUM'),
    },
    'dhcp': {
        'unexpected_assignment': ('dhcp_unexpected_assignment', 'MEDIUM', 'T1557.003', 'DHCP Spoofing', 'Credential Access', 'MEDIUM'),
        'ip_conflict': ('dhcp_ip_conflict', 'HIGH', 'T1557.003', 'DHCP Spoofing', 'Credential Access', 'HIGH'),
        'rogue_server': ('dhcp_rogue_server', 'HIGH', 'T1557.003', 'DHCP Spoofing', 'Credential Access', 'HIGH'),
        'short_lease': ('dhcp_suspicious_lease', 'MEDIUM', 'T1557.003', 'DHCP Spoofing', 'Credential Access', 'MEDIUM'),
        'long_lease': ('dhcp_suspicious_lease', 'MEDIUM', 'T1557.003', 'DHCP Spoofing', 'Credential Access', 'MEDIUM'),
    },
    'sqlserver_audit': {
        'unusual_login': ('database_unusual_login', 'HIGH', 'T1110.001', 'Password Guessing', 'Credential Access', 'HIGH'),
        'privilege_change': ('database_privilege_change', 'HIGH', 'T1098', 'Account Manipulation', 'Persistence', 'HIGH'),
        'bulk_export': ('database_bulk_export', 'HIGH', 'T1213', 'Data from Information Repositories', 'Collection', 'HIGH'),
        'sql_injection': ('database_sql_injection', 'HIGH', 'T1190', 'Exploit Public-Facing Application', 'Initial Access', 'HIGH'),
        'suspicious_query': ('database_suspicious_query', 'HIGH', 'T1059.003', 'Windows Command Shell', 'Execution', 'HIGH'),
        'destructive_operation': ('database_destructive_operation', 'CRITICAL', 'T1485', 'Data Destruction', 'Impact', 'HIGH'),
        'unauthorized_sensitive_access': ('database_sensitive_access', 'CRITICAL', 'T1005', 'Data from Local System', 'Collection', 'HIGH'),
        'sensitive_data_access': ('database_sensitive_data_access', 'HIGH', 'T1005', 'Data from Local System', 'Collection', 'MEDIUM'),
        'bulk_access': ('database_bulk_access', 'HIGH', 'T1213', 'Data from Information Repositories', 'Collection', 'MEDIUM'),
    },
}
_STRUCTURED_RULES['postgresql_audit'] = {
    **_STRUCTURED_RULES['sqlserver_audit'],
    'suspicious_query': ('database_suspicious_query', 'HIGH', 'T1059.004', 'Unix Shell', 'Execution', 'HIGH'),
}

_STRUCTURED_REMEDIATION = {
    'malware': ['Quarantine the file and verify its hash against approved test artifacts', 'Review the process tree and endpoint activity'],
    'ransomware': ['Isolate the endpoint if encryption activity is confirmed', 'Preserve recovery data and inspect recent process execution'],
    'suspicious_process': ['Verify whether the security utility is approved on this endpoint', 'Review its process tree, output files, and credential-access activity'],
    'encoded_powershell': ['Review the decoded script and parent process', 'Restrict encoded PowerShell where not operationally required'],
    'powershell_bypass': ['Confirm the process owner and approved administration workflow', 'Review the complete command line and resulting child processes'],
    'office_powershell': ['Inspect the Office document and child process chain', 'Block untrusted Office child-process execution'],
    'malicious_command': ['Inspect the command arguments and downloaded content', 'Contain the endpoint if execution is unauthorized'],
    'unauthorized_remote_tool': ['Confirm tool approval and owner', 'Remove unauthorized remote access and review its sessions'],
    'process_injection': ['Inspect the source and target process memory activity', 'Isolate the endpoint if unauthorized injection is confirmed'],
    'persistence': ['Review the Run key or scheduled task definition', 'Remove unauthorized startup configuration and validate the parent process'],
    'privilege_escalation': ['Validate the token transition or privilege assignment', 'Revoke unauthorized privileges and inspect the initiating process'],
    'endpoint_isolation': ['Confirm the endpoint is isolated and record the response action'],
    'suspicious_domain': ['Review the domain and DNS response context', 'Block the domain only after validating the indicator'],
    'tunneling': ['Inspect query labels, TXT payload patterns, and resolver logs', 'Restrict the originating host if covert DNS is confirmed'],
    'dga': ['Review the queried domain and surrounding endpoint events', 'Check resolver telemetry for related generated domains'],
    'query_volume': ['Review the source host and destination domains', 'Apply rate controls only if the query burst is unauthorized'],
    'txt_burst': ['Inspect TXT query names and response sizes', 'Investigate the originating host for DNS-based data transfer'],
    'nxdomain_burst': ['Review failed domain patterns and the requesting process', 'Check for repeated generated-domain lookups'],
    'unexpected_assignment': ['Compare the client assignment with DHCP lease history', 'Verify the MAC address and authorized server'],
    'ip_conflict': ['Inspect both DHCP leases and client identities', 'Resolve the conflicting reservation after validating ownership'],
    'rogue_server': ['Identify and disable the unauthorized DHCP server', 'Review affected leases and network changes'],
    'short_lease': ['Validate the lease policy and requesting client', 'Investigate repeated short lease churn'],
    'long_lease': ['Validate the lease policy and DHCP server configuration', 'Correct lease duration if it exceeds the approved range'],
    'unusual_login': ['Review database authentication logs for the user and source', 'Apply account lockout and credential rotation policy as appropriate'],
    'privilege_change': ['Verify the database principal and change authorization', 'Revoke unauthorized role or privilege changes'],
    'bulk_export': ['Validate the export destination and requesting principal', 'Restrict export permissions and preserve the audit trail'],
    'sql_injection': ['Review the statement and the application path that submitted it', 'Use parameterized queries and inspect affected accounts or objects'],
    'suspicious_query': ['Review the database-specific command or function and its execution context', 'Restrict unsafe database features if not required'],
    'destructive_operation': ['Confirm whether the destructive statement was approved', 'Preserve audit logs and restore data only through the approved recovery process'],
    'unauthorized_sensitive_access': ['Investigate the denied sensitive-object access attempt', 'Review grants, account activity, and repeated access attempts'],
    'sensitive_data_access': ['Verify the user, object classification, and business purpose', 'Review related queries and data-access policy'],
    'bulk_access': ['Validate the query, principal, and returned row volume', 'Review data export controls and the application workload'],
}


def detect_structured_sources():
    results = []
    for source, rules in _STRUCTURED_RULES.items():
        logs = get_logs_since(settings.structured_detection_window, event_type=source)
        for action, ip, explanation, events in structured_matches(source, logs):
            alert_type, severity, mitre_id, technique, tactic, confidence = rules[action]
            entities = [structured_event_data(event) for event in events] if source == 'dns' else []
            alert = _alert(
                alert_type, severity, ip,
                f'{source}: {explanation}',
                mitre_id, technique, tactic, evidence=_event_evidence(events),
                affected_users=sorted({e['username'] for e in events if e['username'] not in ('', '-')}),
                affected_paths=sorted({e['path'] for e in events if e['path']}),
                affected_hosts=sorted({e['hostname'] for e in events if e.get('hostname')}),
                affected_domains=sorted({
                    (item.get('query_name') or item.get('path', '')).strip().lower().rstrip('.')
                    for item in entities if item and isinstance(item.get('query_name') or item.get('path'), str)
                    and (item.get('query_name') or item.get('path', '')).strip()
                }) if source == 'dns' else [],
                confidence=confidence, remediation=_STRUCTURED_REMEDIATION[action],
                window=settings.structured_detection_window, cooldown_event_type=source,
            )
            if alert:
                results.append(alert)
    return results


# ── Run All ───────────────────────────────────────────────────────────────────
def detect_prompt_injection():
    if not prompt_injection_enabled():
        return []
    by_ip = {}
    for log in get_logs_since(5):
        hits = matches_event(log)
        if hits:
            by_ip.setdefault(log["source_ip"], []).append((log, hits))
    results = []
    for ip, matches in by_ip.items():
        records = _event_evidence([log for log, _ in matches])
        if not is_new_batch_evidence(records):
            continue
        new_record = next(item for item in records if is_new_batch_evidence([item]))
        records.remove(new_record)
        records.insert(0, new_record)
        logs_by_id = {log.get("id"): log for log, _ in matches}
        for record in records:
            log = logs_by_id.get(record.get("event_id"))
            if log:
                record["user_agent"] = log.get("user_agent", "")
                record["structured_data_json"] = log.get("structured_data_json", "")
        severity = "MEDIUM" if len(matches) >= 2 or any(len(hits) >= 3 for _, hits in matches) else "LOW"
        timestamp = max(log["timestamp"] for log, _ in matches)
        existing = get_prompt_injection_alert(ip, timestamp, 5)
        if existing:
            ids = {item.get("event_id") for item in records if item.get("event_id") is not None}
            existing_ids = {item.get("event_id") for item in existing["evidence"] if item.get("event_id") is not None}
            if ids and existing_ids and len(ids | existing_ids) >= 2:
                severity = "MEDIUM"
            updated = update_prompt_injection_alert(existing["id"], severity, records)
            if updated:
                updated["_updated_existing"] = True
                results.append(updated)
            continue
        alert = _alert(
            "ai_prompt_injection", severity, ip,
            f"Text aimed at AI tools detected from {ip}", "", "", "",
            evidence=records[:10], confidence="MEDIUM",
            remediation=["Review the source and preserve the original evidence."],
        )
        if alert:
            results.append(alert)
    return results


def run_all(*, strict=False, extra_ioc_ips=None):
    alerts = []
    for fn in [detect_brute_force, detect_port_scan, detect_malware_ioc,
               detect_sql_injection, detect_xss, detect_privilege_escalation,
               detect_lateral_movement, detect_data_exfiltration,
               detect_ssh_password_spraying, detect_ssh_invalid_user_abuse,
               detect_ssh_success_after_failures, detect_ssh_multi_ip_activity,
               detect_apache_sql_injection, detect_apache_xss,
               detect_apache_traversal_lfi, detect_apache_sensitive_path_probing,
               detect_apache_suspicious_methods, detect_apache_404_bursts,
               detect_apache_abnormal_activity, detect_structured_sources,
               detect_prompt_injection]:
        try:
            alerts.extend((fn(extra_ips=extra_ioc_ips) if fn is detect_malware_ioc else fn()) or [])
        except Exception as exc:
            logger.error("Detection function %s failed (%s)", fn.__name__, type(exc).__name__)
            if strict:
                raise
    return alerts
