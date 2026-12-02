"""Line-by-line source identification for mixed log input."""
import csv
import json
import re

from collectors.collector import parse_apache_access_log_text, parse_auth_log_text
from collectors.structured import parse_structured_log_text

_SSH_PREFIX = re.compile(
    r"^(?:<\d{1,3}>)?(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+\S+\s+sshd(?:\[\d+\])?:"
)
_APACHE_PREFIX = re.compile(r'^\S+\s+\S+\s+\S+\s+\[[^\]]+\]\s+"')
_SQLSERVER_MARKER = re.compile(
    r"\bxp_cmdshell\b|\bsp_oacreate\b|\bopenrowset\b|\bbcp\b|"
    r"\balter\s+server\s+role\b", re.IGNORECASE,
)
_POSTGRES_MARKER = re.compile(
    r"\bcopy\b|\balter\s+role\b|\bpg_read_(?:file|binary_file)\b|"
    r"\bdblink_connect\b|\blo_export\b", re.IGNORECASE,
)
_STRUCTURED_SOURCES = ("edr", "dns", "dhcp", "sqlserver", "postgresql")
_SOURCE_ALIASES = {
    "ssh": "ssh", "ssh_login": "ssh", "ssh authentication": "ssh",
    "apache": "apache", "apache_access": "apache",
    "edr": "edr", "dns": "dns", "dhcp": "dhcp",
    "sqlserver": "sqlserver", "sql_server": "sqlserver", "sql server": "sqlserver",
    "postgresql": "postgresql", "postgres": "postgresql", "pgsql": "postgresql",
}
_STRUCTURED_SYSLOG = re.compile(
    r"^(?:<\d{1,3}>)?(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+secvanta-"
    r"(?P<source>edr|dns|dhcp|sqlserver|postgresql)(?:\[\d+\])?:\s*(?P<body>.*)$",
    re.IGNORECASE,
)


class StructuredFormats:
    """Parse documented single-line CSV rows and JSON-bearing syslog records."""

    def __init__(self):
        self.csv_header = None

    def parse(self, line, selected_source=None):
        match = _STRUCTURED_SYSLOG.match(line)
        if match:
            source = match.group("source").lower()
            if selected_source and source != selected_source:
                return source, [], [{"message": "Syslog source does not match selected source"}], "syslog"
            body = match.group("body")
            try:
                value = json.loads(body)
            except json.JSONDecodeError:
                value = None
            candidates = _json_sources(value, source)
            if candidates - {source}:
                return source, [], [{"message": "Syslog source conflicts with record fields"}], "syslog"
            return self._structured(body, line, source, "syslog")

        try:
            fields = next(csv.reader([line], strict=True))
        except csv.Error:
            if self.csv_header:
                first = line.partition(",")[0].strip().lower()
                source = selected_source or (
                    _SOURCE_ALIASES.get(first) if self.csv_header[0] == "source" else None
                )
                if source in _STRUCTURED_SOURCES:
                    return source, [], [{"message": "Malformed CSV record"}], "csv"
            return None
        header = [field.strip().lower() for field in fields]
        if (len(header) == len(set(header))
                and {"timestamp", "source_ip", "action"} <= set(header)
                and (selected_source in _STRUCTURED_SOURCES or "source" in header)):
            self.csv_header = header
            return selected_source, [], [], "csv_header"
        if not self.csv_header or line.lstrip().startswith("{") or _SSH_PREFIX.match(line) or _APACHE_PREFIX.match(line):
            return None
        data = dict(zip(self.csv_header, fields))
        source = selected_source or _SOURCE_ALIASES.get(data.get("source", "").strip().lower())
        if source not in _STRUCTURED_SOURCES:
            return (None, [], [], "csv") if len(fields) > 1 else None
        if len(fields) != len(self.csv_header):
            return source, [], [{"message": "CSV field count does not match header"}], "csv"
        data = {key: value for key, value in data.items() if value != ""}
        try:
            for key in ("authorized", "access_denied", "sensitive"):
                if key in data:
                    value = data[key].strip().lower()
                    if value not in ("true", "false"):
                        raise ValueError(f"{key} must be true or false")
                    data[key] = value == "true"
            for key in ("lease_seconds", "affected_rows"):
                if key in data:
                    data[key] = int(data[key])
        except ValueError as exc:
            return source, [], [{"message": str(exc)}], "csv"
        if _json_sources(data, source) - {source}:
            return source, [], [{"message": "CSV source conflicts with record fields"}], "csv"
        return self._structured(json.dumps(data), line, source, "csv")

    @staticmethod
    def _structured(body, original, source, format_name):
        events, errors, _, _ = parse_structured_log_text(body, source)
        if events:
            events[0]["structured_data_json"] = body
            events[0]["raw_log"] = original
        return source, events, errors, format_name


def _json_sources(value, context_source=None):
    if not isinstance(value, dict):
        return set()
    explicit = set()
    for key in ("source_type", "source", "db_engine", "engine"):
        candidate = value.get(key)
        if isinstance(candidate, str) and candidate.strip().lower() in _SOURCE_ALIASES:
            explicit.add(_SOURCE_ALIASES[candidate.strip().lower()])
    keys = set(value)
    candidates = set()
    if keys & {"process_name", "command_line", "parent_process", "sha256", "target_process",
               "registry_key", "integrity_level", "previous_integrity_level"}:
        candidates.add("edr")
    action = value.get("action")
    if (keys & {"query_name", "query_type", "response_code"}
            or (isinstance(action, str) and action.lower() == "query"
                and "path" in keys and "sql" not in keys and not candidates)):
        candidates.add("dns")
    if keys & {"assigned_ip", "mac", "lease_seconds", "server_id"}:
        candidates.add("dhcp")
    if isinstance(value.get("sql"), str):
        sql = value["sql"]
        dialects = set()
        if _SQLSERVER_MARKER.search(sql):
            dialects.add("sqlserver")
        if _POSTGRES_MARKER.search(sql):
            dialects.add("postgresql")
        if not dialects and not (explicit | {context_source}).intersection({"sqlserver", "postgresql"}):
            dialects.update(("sqlserver", "postgresql"))
        candidates.update(dialects)
    operation = value.get("operation")
    if isinstance(operation, str) and operation.lower() == "login" and isinstance(value.get("status"), str):
        if value.get("database") or value.get("db_engine") or value.get("engine"):
            candidate = _SOURCE_ALIASES.get(str(value.get("database") or value.get("db_engine") or value.get("engine")).lower())
            if candidate:
                candidates.add(candidate)
    candidates.update(explicit)
    return candidates


def _json_source(value):
    candidates = _json_sources(value)
    return next(iter(candidates)) if len(candidates) == 1 else None


def identify_log_source(line):
    """Return a source ID or None when this line cannot be attributed safely."""
    if _SSH_PREFIX.match(line):
        return "ssh"
    if _APACHE_PREFIX.match(line):
        return "apache"
    try:
        source = _json_source(json.loads(line))
    except (json.JSONDecodeError, TypeError):
        candidates = set()
        for token, candidate in (
            ('"process_name"', "edr"), ('"command_line"', "edr"),
            ('"query_name"', "dns"), ('"query_type"', "dns"),
            ('"assigned_ip"', "dhcp"), ('"lease_seconds"', "dhcp"),
            ('"mac"', "dhcp"), ('"sql"', None),
        ):
            if token in line:
                if token == '"sql"':
                    sql_match = re.search(r'"sql"\s*:\s*"((?:\\.|[^"\\])*)"', line, re.IGNORECASE)
                    if sql_match:
                        try:
                            sql = json.loads(f'"{sql_match.group(1)}"')
                        except json.JSONDecodeError:
                            continue
                        if _SQLSERVER_MARKER.search(sql):
                            candidates.add("sqlserver")
                        if _POSTGRES_MARKER.search(sql):
                            candidates.add("postgresql")
                else:
                    candidates.add(candidate)
        source = next(iter(candidates)) if len(candidates) == 1 else None
    return source if source in {"ssh", "apache", *_STRUCTURED_SOURCES} else None


def _parse_one(line, source):
    if source == "ssh":
        return parse_auth_log_text(line)
    if source == "apache":
        return parse_apache_access_log_text(line)
    return parse_structured_log_text(line, source)


def parse_mixed_log_text(text):
    events, errors, line_results = [], [], []
    ignored = 0
    formats = StructuredFormats()
    lines = text.splitlines()
    for number, line in enumerate(lines, 1):
        if not line.strip():
            line_results.append({
                "line_number": number, "source": None, "status": "ignored",
                "raw_line": line, "error": None,
            })
            ignored += 1
            continue
        converted = formats.parse(line)
        if converted and converted[3] == "csv_header":
            line_results.append({
                "line_number": number, "source": None, "status": "ignored",
                "raw_line": line, "error": None, "format": "csv_header",
            })
            ignored += 1
            continue
        source = converted[0] if converted else identify_log_source(line)
        if source is None:
            line_results.append({
                "line_number": number, "source": None, "status": "unclassified",
                "raw_line": line, "error": None, "format": converted[3] if converted else "",
            })
            continue
        if converted:
            _, parsed, parse_errors, format_name = converted
            source_ignored = 0
        else:
            parsed, parse_errors, source_ignored, _ = _parse_one(line, source)
            format_name = "syslog" if source == "ssh" else "apache" if source == "apache" else "json"
        if parsed:
            event = parsed[0]
            event["_analysis_line_number"] = number
            event["_analysis_source"] = source
            events.append(event)
            line_results.append({
                "line_number": number, "source": source, "status": "parsed",
                "raw_line": line, "error": None, "format": format_name,
            })
        elif parse_errors:
            error = parse_errors[0]["message"]
            errors.append({"line": number, "source": source, "message": error})
            line_results.append({
                "line_number": number, "source": source, "status": "error",
                "raw_line": line, "error": error, "format": format_name,
            })
        else:
            ignored += source_ignored
            line_results.append({
                "line_number": number, "source": source, "status": "ignored",
                "raw_line": line, "error": None, "format": format_name,
            })
    counts = {
        source: {
            "lines": sum(item["source"] == source for item in line_results),
            "parsed": sum(item["source"] == source and item["status"] == "parsed" for item in line_results),
            "errors": sum(item["source"] == source and item["status"] == "error" for item in line_results),
            "ignored": sum(item["source"] == source and item["status"] == "ignored" for item in line_results),
            "ingested": 0, "duplicates": 0,
        }
        for source in ("ssh", "apache", *_STRUCTURED_SOURCES)
    }
    return events, errors, ignored, len(lines), line_results, counts
