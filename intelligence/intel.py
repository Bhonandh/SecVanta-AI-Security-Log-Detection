"""Cached VirusTotal and AbuseIPDB lookups with explicit provenance."""
import calendar
import ipaddress
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from database.store import get_cached_intel, save_cached_intel, save_intel
from http_response import read_limited_response

VT_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
TIMEOUT_SECONDS = 8


def _get_json(url, headers):
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            data = json.loads(read_limited_response(response))
            return data, {"status": "ok", "http_status": getattr(response, "status", 200)}
    except urllib.error.HTTPError as exc:
        return None, {
            "status": "rate_limited" if exc.code == 429 else "http_error",
            "http_status": exc.code,
            "retry_after": exc.headers.get("Retry-After"),
        }
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        return None, {"status": "unavailable", "error": str(exc)[:300]}


def _check_virustotal(ip):
    if not VT_KEY:
        return None, {"status": "not_configured"}
    data, state = _get_json(
        f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(ip, safe=':.')}",
        {"x-apikey": VT_KEY},
    )
    if data is None:
        return None, state
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    malicious_votes = int(stats.get("malicious", 0) or 0)
    return {
        "provider": "virustotal", "malicious": malicious_votes > 2,
        "score": min(100, malicious_votes * 10), "country": attrs.get("country"),
        "malicious_votes": malicious_votes, "reputation": attrs.get("reputation"),
    }, state


def _check_abuseipdb(ip):
    if not ABUSE_KEY:
        return None, {"status": "not_configured"}
    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    data, state = _get_json(
        f"https://api.abuseipdb.com/api/v2/check?{query}",
        {"Key": ABUSE_KEY, "Accept": "application/json"},
    )
    if data is None:
        return None, state
    values = data.get("data", {})
    score = int(values.get("abuseConfidenceScore", 0) or 0)
    return {
        "provider": "abuseipdb", "malicious": score > 25, "score": score,
        "country": values.get("countryCode"), "reports": values.get("totalReports", 0),
        "isp": values.get("isp"),
    }, state


def check_ip(ip: str) -> dict:
    """Lookup a valid IP, return cached provider results when fresh, and persist provenance."""
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return {"ip": ip, "malicious": None, "score": None, "country": None,
                "source": "unavailable", "provenance": {"status": "invalid_ip"}}

    address = ipaddress.ip_address(ip)
    if not address.is_global:
        return {
            "ip": ip, "malicious": None, "score": None, "country": None,
            "source": "private/reserved",
            "provenance": {"status": "private_or_reserved"},
        }

    cached = get_cached_intel(ip, max_age_seconds=3600)
    if cached:
        provider_states = cached.get("provenance", {}).get("providers", {}).values()
        has_success = any(state.get("status") == "ok" for state in provider_states)
        age = time.time() - calendar.timegm(time.strptime(cached["fetched_at"], '%Y-%m-%d %H:%M:%S'))
        if has_success or age < 60:
            result = dict(cached["result"])
            result["provenance"] = dict(result.get("provenance", {}), cached=True)
            return result

    vt, vt_state = _check_virustotal(ip) if VT_KEY else (None, {"status": "not_configured"})
    abuse, abuse_state = _check_abuseipdb(ip) if ABUSE_KEY else (None, {"status": "not_configured"})
    available = [item for item in (vt, abuse) if item]
    if available:
        scores = [item["score"] for item in available if item.get("score") is not None]
        countries = [item.get("country") for item in available if item.get("country")]
        result = {
            "ip": ip,
            "malicious": any(item["malicious"] for item in available),
            "score": max(scores) if scores else None,
            "country": countries[0] if countries else None,
            "source": "+".join(item["provider"] for item in available),
            "vt_votes": vt.get("malicious_votes") if vt else None,
            "abuse_score": abuse.get("score") if abuse else None,
            "isp": abuse.get("isp") if abuse else None,
            "reports": abuse.get("reports") if abuse else None,
        }
    else:
        result = {
            "ip": ip, "malicious": None, "score": None, "country": None,
            "source": "unavailable", "vt_votes": None, "abuse_score": None,
            "isp": None, "reports": None,
        }
    provenance = {
        "providers": {"virustotal": vt_state, "abuseipdb": abuse_state},
        "cached": False,
    }
    result["provenance"] = provenance
    save_intel(ip, result["malicious"], result["score"], result["country"], result["source"], provenance)
    save_cached_intel(ip, result, provenance)
    return result
