"""Parser for SecVanta's documented synthetic JSON Lines format."""
import ipaddress
import json
import re
from datetime import datetime, timezone


_STRING_FIELDS = {
    "user", "host", "path", "status", "process_name", "command_line",
    "parent_process", "sha256", "operation", "target_process", "registry_key",
    "query_name", "query_type", "response_code", "assigned_ip", "mac",
    "sql", "object", "server_id", "integrity_level", "previous_integrity_level",
    "privilege", "database", "role",
}
_BOOLEAN_FIELDS = {"authorized", "access_denied", "sensitive"}
_INTEGER_FIELDS = {"lease_seconds", "affected_rows"}
_SOURCE_FIELDS = {
    "edr": {"process_name", "command_line", "parent_process", "sha256", "operation",
            "target_process", "registry_key", "authorized", "integrity_level",
            "previous_integrity_level", "privilege"},
    "dns": {"query_name", "query_type", "response_code"},
    "dhcp": {"operation", "assigned_ip", "mac", "host", "server_id", "authorized",
             "lease_seconds"},
    "sqlserver": {"operation", "user", "sql", "object", "sensitive", "access_denied",
                  "affected_rows", "database", "role", "authorized"},
    "postgresql": {"operation", "user", "sql", "object", "sensitive", "access_denied",
                   "affected_rows", "database", "role", "authorized"},
}
_MAC_ADDRESS = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\Z")
_DNS_LABEL = re.compile(r"[a-zA-Z0-9_-]{1,63}\Z")


def _validate_source_fields(data, source):
    source_fields = _SOURCE_FIELDS[source]
    for key in source_fields & _STRING_FIELDS:
        if key in data and not isinstance(data[key], str):
            raise ValueError(f"{key} must be a string")
    for key in source_fields & _BOOLEAN_FIELDS:
        if key in data and not isinstance(data[key], bool):
            raise ValueError(f"{key} must be a boolean")
    for key in source_fields & _INTEGER_FIELDS:
        if key in data and (isinstance(data[key], bool) or not isinstance(data[key], int)):
            raise ValueError(f"{key} must be an integer")
    if source == "edr":
        if data.get("sha256") and (len(data["sha256"]) != 64
                                   or any(c not in "0123456789abcdefABCDEF" for c in data["sha256"])):
            raise ValueError("sha256 must contain 64 hexadecimal characters")
    elif source == "dns":
        query_type = data.get("query_type")
        if query_type and query_type.upper() not in {
            "A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT",
        }:
            raise ValueError("query_type is not a supported DNS record type")
        domain = data.get("query_name") or data.get("path")
        if domain:
            normalized = domain.rstrip(".")
            if len(normalized) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in normalized.split(".")):
                raise ValueError("query_name must be a valid DNS name")
    elif source == "dhcp":
        if data.get("mac") and not _MAC_ADDRESS.fullmatch(data["mac"]):
            raise ValueError("mac must use six colon-separated hexadecimal octets")
        if data.get("assigned_ip"):
            try:
                ipaddress.ip_address(data["assigned_ip"])
            except ValueError as exc:
                raise ValueError("assigned_ip must be a valid IP address") from exc
        if "lease_seconds" in data and data["lease_seconds"] <= 0:
            raise ValueError("lease_seconds must be positive")
    elif source in ("sqlserver", "postgresql"):
        if "affected_rows" in data and data["affected_rows"] < 0:
            raise ValueError("affected_rows must not be negative")


def parse_structured_log_text(text, source):
    if source not in _SOURCE_FIELDS:
        raise ValueError(f"Unsupported structured log source: {source}")
    events, errors = [], []
    lines = text.splitlines()
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            data = json.loads(line)
            if not isinstance(data, dict):
                raise ValueError("Record must be an object")
            for key in ("timestamp", "source_ip", "action"):
                if not isinstance(data.get(key), str) or not data[key].strip():
                    raise ValueError(f"{key} must be a non-empty string")
            timestamp = datetime.fromisoformat(data["timestamp"].replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError("timestamp must include a timezone")
            ip = str(ipaddress.ip_address(data["source_ip"]))
            for key in _STRING_FIELDS - _SOURCE_FIELDS[source]:
                if key in data and not isinstance(data[key], str):
                    raise ValueError(f"{key} must be a string")
            for key in _BOOLEAN_FIELDS - _SOURCE_FIELDS[source]:
                if key in data and not isinstance(data[key], bool):
                    raise ValueError(f"{key} must be a boolean")
            for key in _INTEGER_FIELDS - _SOURCE_FIELDS[source]:
                if key in data and (isinstance(data[key], bool) or not isinstance(data[key], int)):
                    raise ValueError(f"{key} must be an integer")
            _validate_source_fields(data, source)
            status = data.get("status", "unknown")
            if status not in ("success", "failed", "unknown"):
                raise ValueError("status must be success, failed, or unknown")
            events.append({
                "timestamp": timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                "source_ip": ip,
                "event_type": f"{source}_audit" if source in ("sqlserver", "postgresql") else source,
                "username": data.get("user", "-"),
                "hostname": data.get("host", ""),
                "path": data.get("path") or (data.get("query_name", "") if source == "dns"
                                              else data.get("object", "")),
                "status": status,
                "event_action": data["action"].lower(),
                "auth_method": source,
                "raw_log": line,
            })
        except (ValueError, TypeError, OverflowError) as exc:
            errors.append({"line": number, "message": str(exc)})
    return events, errors, 0, len(lines)
