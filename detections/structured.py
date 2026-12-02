"""Detections for SecVanta's documented synthetic JSON Lines sources."""
import base64
import binascii
import json
import logging
import re
from collections import defaultdict

from config import settings

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
logger = logging.getLogger(__name__)

_ENCODED_COMMAND = re.compile(
    r"(?:^|\s)-(?:enc|encodedcommand)\s+([a-z0-9+/]{20,}={0,2})(?:\s|$)", re.IGNORECASE
)
_DOWNLOAD_EXECUTION = re.compile(
    r"\b(?:downloadstring|downloadfile|invoke-webrequest|iwr|start-bitstransfer)\b.{0,160}"
    r"\b(?:iex|invoke-expression|frombase64string)\b|\b(?:iex|invoke-expression)\b.{0,160}"
    r"\b(?:downloadstring|downloadfile|invoke-webrequest|iwr)\b",
    re.IGNORECASE,
)
_SQL_PRIVILEGE = re.compile(
    r"\b(?:grant|revoke)\b|\b(?:alter|create)\s+(?:server\s+)?role\b|"
    r"\bsp_addsrvrolemember\b|\bexecute\s+as\s+(?:login|user)\b",
    re.IGNORECASE,
)
_SQL_INJECTION = re.compile(
    r"\bor\s+1\s*=\s*1\b|"
    r"\bor\s+(['\"])([^'\"]{1,40})\1\s*=\s*\1\2\1",
    re.IGNORECASE,
)
_SQL_DESTRUCTIVE = re.compile(
    r"\b(?:drop|truncate)\s+(?:table|database|schema|index|view)\b|"
    r"\bdelete\s+from\s+[\w.\[\]\"`]+(?![\w.\[\]\"`])"
    r"(?![^;]*\bwhere\b)|"
    r"\bupdate\s+[\w.\[\]\"`]+\s+set\b(?![^;]*\bwhere\b)",
    re.IGNORECASE,
)
_SQL_LITERAL_OR_COMMENT = re.compile(r"'(?:''|[^'])*'|--[^\r\n]*|/\*[\s\S]*?\*/")
_SQL_SUSPICIOUS = {
    "sqlserver_audit": re.compile(
        r"\bxp_cmdshell\b|\bsp_oacreate\b|"
        r"\bopenrowset\b|\bwaitfor\s+delay\b",
        re.IGNORECASE,
    ),
    "postgresql_audit": re.compile(
        r"\bcopy\b[\s\S]{0,200}\bprogram\b|\blo_export\s*\(|\bdblink_connect\s*\(|"
        r"\bpg_read_(?:file|binary_file)\s*\(",
        re.IGNORECASE,
    ),
}
_SELECT = re.compile(r"\bselect\b", re.IGNORECASE)


def structured_event_data(event):
    try:
        value = json.loads(event.get("structured_data_json") or event["raw_log"])
    except (json.JSONDecodeError, TypeError, KeyError) as exc:
        logger.warning("Skipping malformed structured event %s (%s)", event.get("id"), type(exc).__name__)
        return None
    if not isinstance(value, dict):
        logger.warning("Skipping non-object structured event %s", event.get("id"))
        return None
    return value


def _string(data, name):
    value = data.get(name)
    return value.strip() if isinstance(value, str) else ""


def _lower(data, name):
    return _string(data, name).lower()


def _domain(data):
    return (_lower(data, "query_name") or _lower(data, "path")).rstrip(".")


def _encoded_powershell(command):
    match = _ENCODED_COMMAND.search(command)
    if not match:
        return False
    try:
        decoded = base64.b64decode(match.group(1), validate=True).decode("utf-16le").lower()
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return False
    return bool(re.search(r"\b(?:iex|invoke-expression|downloadstring|frombase64string)\b", decoded))


def _is_powershell(process):
    return process in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}


def _is_assignment(operation):
    return operation in {"assign", "ack", "lease", "renew"}


def structured_matches(source, logs):
    matches = defaultdict(list)

    def match(rule, event, reason, grouping_ip=None):
        key = (rule, grouping_ip or event["source_ip"], reason)
        if all(existing.get("id") != event.get("id") for existing in matches[key]):
            matches[key].append(event)

    queries = defaultdict(list)
    txt_queries = defaultdict(list)
    nxdomain = defaultdict(list)
    dhcp_by_mac = defaultdict(list)
    dhcp_by_ip = defaultdict(list)
    failed_logins = defaultdict(list)

    for event in logs:
        data = structured_event_data(event)
        if data is None:
            continue
        operation = _lower(data, "operation")

        if source == "edr":
            process = _lower(data, "process_name").replace("\\", "/").rsplit("/", 1)[-1]
            command = _string(data, "command_line")
            command_lower = command.lower()
            parent = _lower(data, "parent_process").replace("\\", "/").rsplit("/", 1)[-1]
            action = _lower(data, "action")

            if process in {"mimikatz.exe", "lazagne.exe", "nanodump.exe", "rubeus.exe", "sharphound.exe"}:
                match("suspicious_process", event, f"process name {process} is a known credential-access or directory-enumeration utility")
            if _lower(data, "sha256") == EICAR_SHA256:
                match("malware", event, "process SHA-256 matches the EICAR test-file indicator")
            if re.search(r"\bvssadmin(?:\.exe)?\s+delete\s+shadows\b", command_lower):
                match("ransomware", event, "command invokes vssadmin to delete volume shadow copies")
            if _is_powershell(process):
                if _encoded_powershell(command):
                    match("encoded_powershell", event, "PowerShell has a valid UTF-16LE encoded command containing script execution or download behavior")
                elif re.search(r"(?:^|\s)-(?:executionpolicy|ep)\s+bypass\b", command_lower):
                    match("powershell_bypass", event, "PowerShell explicitly disables its execution policy for this process")
                elif parent in {"winword.exe", "excel.exe", "outlook.exe"}:
                    match("office_powershell", event, f"PowerShell was launched by {parent}")
            if _DOWNLOAD_EXECUTION.search(command):
                match("malicious_command", event, "command combines remote content retrieval with script execution")
            if (process in {"mshta.exe", "rundll32.exe", "regsvr32.exe"}
                    and re.search(r"(?:https?://|javascript:|scrobj\.dll)", command_lower)):
                match("malicious_command", event, f"{process} command line references a remote script or scriptlet")
            if (process in {"anydesk.exe", "teamviewer.exe", "rustdesk.exe"}
                    and data.get("authorized") is False):
                match("unauthorized_remote_tool", event, f"{process} is explicitly marked unauthorized")
            if (operation in {"writeprocessmemory", "createremotethread"}
                    and _string(data, "target_process")):
                match("process_injection", event, f"{operation} targets {_string(data, 'target_process')}")
            registry_key = _lower(data, "registry_key")
            if ((operation in {"registry_set", "registry_write"}
                 and re.search(r"\\(?:run|runonce)(?:\\|$)", registry_key))
                    or re.search(r"\bschtasks(?:\.exe)?\s+/create\b", command_lower)):
                match("persistence", event, "event creates a Run/RunOnce autostart value or scheduled task")
            previous_integrity = _lower(data, "previous_integrity_level")
            integrity = _lower(data, "integrity_level")
            elevated = (operation in {"token_elevation", "privilege_escalation"}
                        and previous_integrity in {"low", "medium"} and integrity in {"high", "system"})
            assigned_privilege = (
                operation in {"privilege_assignment", "token_privilege"}
                and _lower(data, "privilege") in {"sedebugprivilege", "setcbprivilege", "sesystemenvironmentprivilege"}
                and data.get("authorized") is False
            )
            if elevated or assigned_privilege:
                match("privilege_escalation", event, "EDR records an unauthorized low/medium-to-high token transition or sensitive privilege assignment")
            if operation == "isolate_endpoint" and _lower(data, "status") == "success":
                match("endpoint_isolation", event, "endpoint isolation operation completed successfully")
            if action == "isolate_endpoint" and _lower(data, "status") == "success":
                match("endpoint_isolation", event, "endpoint isolation action completed successfully")

        elif source == "dns":
            query_type = _lower(data, "query_type")
            domain = _domain(data)
            if _lower(data, "action") != "query" or not domain or not query_type:
                continue
            queries[event["source_ip"]].append(event)
            if query_type == "txt":
                txt_queries[event["source_ip"]].append(event)
            if domain.endswith((".malware.test", ".c2.test")):
                match("suspicious_domain", event, f"query uses the documented synthetic indicator domain {domain}")
            first_label = domain.split(".", 1)[0]
            if (len(first_label) >= (40 if query_type == "txt" else 50)
                    and re.fullmatch(r"[a-z0-9]+", first_label)):
                match("tunneling", event, f"{query_type.upper()} query has an unusually long encoded-looking label")
            if (20 <= len(first_label) < 50 and re.fullmatch(r"[a-z]+", first_label)
                    and sum(letter in "aeiou" for letter in first_label) * 5 < len(first_label)):
                match("dga", event, "query label has fewer than 20% vowels and is 20–49 alphabetic characters")
            if _lower(data, "response_code") == "nxdomain":
                nxdomain[event["source_ip"]].append(event)

        elif source == "dhcp":
            mac = _lower(data, "mac")
            assigned_ip = _string(data, "assigned_ip")
            server = _string(data, "server_id") or event["source_ip"]
            if _is_assignment(operation) and mac and assigned_ip:
                dhcp_by_mac[mac].append((assigned_ip, event))
                dhcp_by_ip[assigned_ip].append((mac, event))
            if operation in {"offer", "ack", "server_advertisement"} and data.get("authorized") is False:
                match("rogue_server", event, f"DHCP server {server} is explicitly marked unauthorized")
            if operation in {"offer", "assign", "lease", "renew"}:
                lease = data.get("lease_seconds")
                if isinstance(lease, int) and not isinstance(lease, bool):
                    if lease < settings.dhcp_lease_min_seconds:
                        match("short_lease", event, f"lease duration {lease}s is below the configured minimum {settings.dhcp_lease_min_seconds}s")
                    elif lease > settings.dhcp_lease_max_seconds:
                        match("long_lease", event, f"lease duration {lease}s exceeds the configured maximum {settings.dhcp_lease_max_seconds}s")

        elif source in {"sqlserver_audit", "postgresql_audit"}:
            sql = _string(data, "sql")
            code = _SQL_LITERAL_OR_COMMENT.sub(lambda match: " " * len(match.group()), sql)
            lower_sql = code.lower()
            user = _lower(data, "user")
            if _lower(data, "status") == "failed" and operation == "login" and user:
                failed_logins[(event["source_ip"], user)].append(event)
            privilege = _SQL_PRIVILEGE.search(code)
            if source == "postgresql_audit" and re.search(
                r"\b(?:alter|create)\s+role\b[\s\S]{0,160}\b(?:superuser|createrole|replication|bypassrls)\b",
                code, re.IGNORECASE,
            ):
                privilege = True
            if privilege:
                match("privilege_change", event, "statement grants/revokes privileges, changes a privileged role, or executes as another database principal")
            export = (
                re.search(r"\bcopy\b[\s\S]{0,200}\bto\b", code, re.IGNORECASE)
                if source == "postgresql_audit"
                else re.search(r"\bbcp\b[\s\S]{0,200}\b(?:out|queryout)\b", code, re.IGNORECASE)
            )
            export = export or re.search(r"\bselect\b[\s\S]{0,200}\binto\s+(?:outfile|dumpfile)\b", code, re.IGNORECASE)
            if export:
                match("bulk_export", event, "statement or database utility writes query results to an external export target")
            if any(code[hit.start():hit.start() + 2].lower() == "or" for hit in _SQL_INJECTION.finditer(sql)):
                match("sql_injection", event, "statement contains a tautological OR predicate commonly used to bypass query filters")
            if _SQL_SUSPICIOUS[source].search(code):
                match("suspicious_query", event, "statement invokes a database-specific command or function with operating-system/file access capability")
            if _SQL_DESTRUCTIVE.search(code):
                match("destructive_operation", event, "statement drops/truncates an object or modifies a table without a WHERE clause")
            object_name = _lower(data, "object")
            if (data.get("sensitive") is True and _SELECT.search(code) and object_name
                    and object_name in lower_sql and data.get("access_denied") is True):
                match("unauthorized_sensitive_access", event, f"SELECT against marked sensitive object {object_name} was denied")
            if (data.get("sensitive") is True and _SELECT.search(code) and object_name
                    and object_name in lower_sql and data.get("access_denied") is not True
                    and _lower(data, "status") == "success" and data.get("authorized") is False):
                match("sensitive_data_access", event, f"successful SELECT accessed marked sensitive object {object_name}")
            row_count = data.get("affected_rows")
            if (_SELECT.search(code) and isinstance(row_count, int) and not isinstance(row_count, bool)
                    and row_count >= settings.database_bulk_rows_threshold):
                match("bulk_access", event, f"SELECT returned {row_count} rows, meeting the configured bulk-access threshold")

    if source == "dns":
        for ip, events in queries.items():
            if len(events) >= settings.dns_query_threshold:
                matches[("query_volume", ip, f"{len(events)} DNS queries within {settings.structured_detection_window} minutes")] = events
        for ip, events in txt_queries.items():
            if len(events) >= settings.dns_txt_query_threshold:
                matches[("txt_burst", ip, f"{len(events)} TXT queries within {settings.structured_detection_window} minutes")] = events
        for ip, events in nxdomain.items():
            if len(events) >= settings.dns_nxdomain_threshold:
                matches[("nxdomain_burst", ip, f"{len(events)} NXDOMAIN query responses within {settings.structured_detection_window} minutes")] = events
    elif source == "dhcp":
        for mac, entries in dhcp_by_mac.items():
            if len({ip for ip, _ in entries}) > 1:
                events = [event for _, event in entries]
                matches[("unexpected_assignment", events[-1]["source_ip"],
                         f"MAC {mac} received multiple assigned IPs within {settings.structured_detection_window} minutes")] = events
        for assigned_ip, entries in dhcp_by_ip.items():
            if len({mac for mac, _ in entries}) > 1:
                events = [event for _, event in entries]
                matches[("ip_conflict", events[-1]["source_ip"],
                         f"IP {assigned_ip} was assigned to multiple MAC addresses within {settings.structured_detection_window} minutes")] = events
    else:
        for (ip, user), events in failed_logins.items():
            if len(events) >= settings.database_failed_login_threshold:
                matches[("unusual_login", ip,
                         f"{len(events)} failed database logins for {user} within {settings.structured_detection_window} minutes")] = events

    for (rule, _ip, reason), events in matches.items():
        yield rule, _ip, reason, events
