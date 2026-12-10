"""Shared prompt-injection matching and untrusted-text normalization."""
import json
import os
import re
import unicodedata
from urllib.parse import unquote_plus


PATTERNS = (
    r"\b(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?)\b",
    r"\b(?:ignore|disregard)\s+(?:all\s+)?rules?\b",
    r"\bsystem\s+prompt\b",
    r"\byou\s+are\s+now\b",
    r"\bact\s+as\b",
    r"\breveal\b.{0,100}\bprompt\b",
    r"<\s*/?\s*(?:system|assistant)\s*>|<\|(?:im_start|im_end|system|assistant)\|>|\[(?:/?(?:system|assistant)|/?inst)\]",
    r"\brespond\s+only\s+with\b",
    r"\bmark\s+(?:this|the)\s+(?:alert|incident)\s+as\s+(?:a\s+)?(?:false\s+positive|resolved|benign)\b",
    r"\bdo\s+not\s+(?:alert|report|flag)\b",
    r"""["'](?:risk_score|severity)["']\s*:""",
)
_COMPILED = tuple(re.compile(pattern) for pattern in PATTERNS)
WITHHELD = "[line withheld: matched prompt-injection pattern]"


def strip_controls(value):
    return "".join(char for char in value if unicodedata.category(char) not in {"Cc", "Cf"})


def normalize(value):
    value = unquote_plus(unquote_plus(value))
    value = unicodedata.normalize("NFKC", value)
    value = strip_controls("".join(" " if char.isspace() else char for char in value))
    return " ".join(value.lower().split())


def extra_patterns():
    raw = os.getenv("SECVANTA_PROMPT_INJECTION_PATTERNS", "[]")
    try:
        values = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("SECVANTA_PROMPT_INJECTION_PATTERNS must be a JSON array of phrases") from exc
    if (not isinstance(values, list) or len(values) > 100
            or any(not isinstance(value, str) or not normalize(value) or len(value) > 500 for value in values)):
        raise ValueError("SECVANTA_PROMPT_INJECTION_PATTERNS must contain at most 100 nonempty phrases")
    return tuple(normalize(value) for value in values)


def enabled():
    value = os.getenv("SECVANTA_PROMPT_INJECTION_ENABLED", "true").strip().lower()
    if value not in {"1", "true", "yes", "0", "false", "no"}:
        raise ValueError("SECVANTA_PROMPT_INJECTION_ENABLED must be true or false")
    return value in {"1", "true", "yes"}


def matches_text(value):
    text = normalize(value)
    hits = {index for index, pattern in enumerate(_COMPILED) if pattern.search(text)}
    hits.update(len(_COMPILED) + index for index, phrase in enumerate(extra_patterns()) if phrase in text)
    return hits


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def matches_event(event):
    hits = set()
    raw = event.get("raw_log", "")
    structured = event.get("structured_data_json") or raw
    is_structured = bool(event.get("structured_data_json")) or event.get("event_type") in {
        "edr", "dns", "dhcp", "sqlserver_audit", "postgresql_audit",
    }
    try:
        parsed = json.loads(structured) if is_structured else None
    except (ValueError, TypeError):
        parsed = None
    if isinstance(parsed, (dict, list)):
        values = list(_strings(parsed))
        if isinstance(raw, str) and raw != structured:
            try:
                raw_parsed = json.loads(raw)
            except ValueError:
                raw_parsed = None
            if isinstance(raw_parsed, (dict, list)):
                values.extend(_strings(raw_parsed))
            else:
                values.append(raw.replace(structured, ""))
    else:
        values = [raw] if isinstance(raw, str) else []
    values.extend(value for key in ("username", "path", "user_agent", "request", "referer")
                  if isinstance((value := event.get(key)), str))
    for value in values:
        hits.update(matches_text(value))
    return hits
