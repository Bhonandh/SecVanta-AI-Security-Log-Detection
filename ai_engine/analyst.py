"""Compatibility adapter for the legacy per-alert analysis response."""
import os
import re

from ai_engine.providers import analyze_incident

# Retained for callers importing the legacy setting; provider selection is centralized.
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")


def analyze_alert(alert: dict) -> dict:
    mitre_id = alert.get("mitre_id") or ""
    tactic = alert.get("tactic") or ""
    technique = alert.get("mitre_technique") or ""
    confirmed = [[mitre_id, technique, tactic]] if mitre_id else []
    incident = {
        "id": alert.get("incident_id") or "",
        "severity": alert.get("severity", "LOW"),
        "summary": alert.get("description", ""),
        "entities": {"ips": alert.get("affected_ips") or [alert.get("source_ip", "")]},
        "mitre": confirmed,
        "alerts": [alert],
    }
    result = analyze_incident(incident)
    url = ""
    if re.fullmatch(r"T\d{4}(?:\.\d{3})?", mitre_id):
        url = f"https://attack.mitre.org/techniques/{mitre_id.replace('.', '/')}/"
    return {
        **result,
        "risk": result["impact"],
        "actions": result["investigation_steps"] + result["remediation_recommendations"],
        "ioc_type": "IP",
        "source": "rule_based" if result["provider"] == "fallback" else result["provider"],
        "mitre_id": mitre_id,
        "tactic": tactic,
        "mitre_url": url,
    }
