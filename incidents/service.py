"""Deterministic alert correlation and explainable incident risk scoring."""
import hashlib

from config import settings
from database import store
from notifications.webhook import notification_snapshot, severity_rank

SEVERITY_BASE = {"CRITICAL": 80, "HIGH": 60, "MEDIUM": 40, "LOW": 20}
CORRELATION_MINUTES = settings.incident_correlation_window
ACTIVE_STATUSES = {"New", "Open", "Investigating"}
ML_RULE_OVERLAP_BONUS = 10


def _timestamp(value):
    try:
        return store._timestamp_epoch(value)
    except (ValueError, TypeError):
        return 0


def _entities(alerts):
    entities = {"ips": set(), "users": set(), "hosts": set(), "paths": set(),
                "domains": set(), "alert_types": set()}
    for alert in alerts:
        entities["alert_types"].add(alert.get("alert_type", "unknown"))
        entities["ips"].update(alert.get("affected_ips") or [ip for ip in alert.get("source_ip", "").split(",") if ip])
        entities["users"].update(user for user in alert.get("affected_users", []) if user and user != "-")
        entities["paths"].update(path for path in alert.get("affected_paths", []) if path)
        entities["hosts"].update(host for host in alert.get("affected_hosts", []) if host)
        entities["domains"].update(domain for domain in alert.get("affected_domains", []) if domain)
        for evidence in alert.get("evidence", []):
            if evidence.get("source_ip"):
                entities["ips"].add(evidence["source_ip"])
            if evidence.get("username") and evidence["username"] != "-":
                entities["users"].add(evidence["username"])
            if evidence.get("hostname"):
                entities["hosts"].add(evidence["hostname"])
            if evidence.get("path"):
                entities["paths"].add(evidence["path"])
    return {key: sorted(values) for key, values in entities.items()}


def _tokens(entities):
    return {f"{kind}:{value}" for kind, values in entities.items()
            if kind != "alert_types" for value in values}


def _risk(alerts, entities, window_minutes=CORRELATION_MINUTES):
    maximum_severity = max((SEVERITY_BASE.get(a.get("severity", "LOW"), 20) for a in alerts), default=20)
    type_bonus = min(15, max(0, len({a.get("alert_type") for a in alerts}) - 1) * 5)
    tactic_bonus = min(10, max(0, len({a.get("tactic") for a in alerts if a.get("tactic")}) - 1) * 3)
    multi_ip_bonus = 5 if len(entities["ips"]) > 1 else 0
    ml_alerts = [alert for alert in alerts if alert.get("detection_source", "rule") == "ml"]
    rule_alerts = [alert for alert in alerts if alert.get("detection_source", "rule") == "rule"]
    overlap = any(
        abs(_timestamp(ml.get("event_timestamp") or ml.get("timestamp")) -
            _timestamp(rule.get("event_timestamp") or rule.get("timestamp"))) <= window_minutes * 60
        and any(
            set(_entities([ml])[kind]) & set(_entities([rule])[kind])
            for kind in ("ips", "users")
        )
        for ml in ml_alerts for rule in rule_alerts
    )
    ml_bonus = ML_RULE_OVERLAP_BONUS if overlap else 0
    score = min(100, maximum_severity + type_bonus + tactic_bonus + multi_ip_bonus + ml_bonus)
    factors = {
        "severity_base": maximum_severity,
        "distinct_detection_bonus": type_bonus,
        "tactic_diversity_bonus": tactic_bonus,
        "multiple_source_ips_bonus": multi_ip_bonus,
        "formula": "min(100, max severity base + detection bonus + tactic diversity bonus + multi-IP bonus)",
    }
    if ml_alerts:
        factors["ml_rule_overlap_bonus"] = ml_bonus
        factors["formula"] = (
            "min(100, max severity base + detection bonus + tactic diversity bonus + "
            "multi-IP bonus + ML/rule overlap bonus)"
        )
    return score, factors


def _incident_id(alert):
    seed = alert.get("fingerprint") or f"alert:{alert['id']}"
    return "INC-" + hashlib.sha256(seed.encode()).hexdigest()[:12].upper()


def correlate_alerts(alerts, window_minutes=CORRELATION_MINUTES, notification_events=None):
    """Attach new alerts to the nearest active incident sharing entities in time."""
    correlated = []
    for alert in alerts:
        entities = _entities([alert])
        tokens = _tokens(entities)
        timestamp = alert.get("event_timestamp") or alert.get("timestamp") or store.now_ts()
        epoch = _timestamp(timestamp)
        candidates = []
        for candidate in store.get_incidents(limit=1000):
            if candidate["status"] not in ACTIVE_STATUSES:
                continue
            within = abs(epoch - _timestamp(candidate.get("last_seen", timestamp))) <= window_minutes * 60
            shared = tokens & _tokens(candidate.get("entities", {}))
            if within and shared:
                candidates.append((len(shared), candidate))
        candidates.sort(key=lambda item: (-item[0], item[1]["created_at"]))

        title = ("Multiple accounts accessed from one source" if alert.get("alert_type") == "lateral_movement"
             else f"{alert.get('alert_type', 'Security').replace('_', ' ').title()} activity")
        is_new = False
        if alert.get("_updated_existing") and alert.get("incident_id"):
            incident = store.get_incident(alert["incident_id"])
        elif candidates:
            incident = store.get_incident(candidates[0][1]["id"])
        else:
            incident = {
                "id": _incident_id(alert), "title": title,
                "status": "New", "created_at": store.now_ts(), "first_seen": timestamp,
                "last_seen": timestamp, "risk_score": 0,
            }
            is_new = True
        previous_severity = incident.get("severity") if incident else None
        if incident is None:
            incident = {
                "id": _incident_id(alert), "title": title,
                "status": "New", "created_at": store.now_ts(), "first_seen": timestamp,
                "last_seen": timestamp, "risk_score": 0,
            }
            is_new = True
        linked_ids = {item["id"] for item in incident.get("alerts", [])}
        linked_ids.add(alert["id"])
        all_alerts = [store.get_alert(alert_id) for alert_id in sorted(linked_ids)]
        all_alerts = [item for item in all_alerts if item]
        merged_entities = _entities(all_alerts)
        score, factors = _risk(all_alerts, merged_entities, window_minutes)
        severities = [item.get("severity", "LOW") for item in all_alerts]
        severity = max(severities, key=lambda value: SEVERITY_BASE.get(value, 20))
        first_seen = min((item.get("event_timestamp") or item.get("timestamp", timestamp) for item in all_alerts), default=timestamp)
        last_seen = max((item.get("event_timestamp") or item.get("timestamp", timestamp) for item in all_alerts), default=timestamp)
        tactics = sorted({item.get("tactic") for item in all_alerts if item.get("tactic")})
        mitre = sorted({(item.get("mitre_id"), item.get("mitre_technique"), item.get("tactic")) for item in all_alerts if item.get("mitre_id")})
        incident.update({
            "title": incident.get("title") or f"Security incident involving {', '.join(merged_entities['ips'][:2])}",
            "severity": severity, "risk_score": score, "risk_factors": factors,
            "entities": merged_entities,
            "summary": f"{len(all_alerts)} correlated alert(s); detections: {', '.join(sorted(merged_entities['alert_types']))}.",
            "first_seen": first_seen, "last_seen": last_seen,
            "updated_at": store.now_ts(), "mitre": [list(value) for value in mitre],
        })
        persisted = store.create_incident(incident, sorted(linked_ids))
        correlated.append(persisted)
        if notification_events is not None and (
            is_new or severity_rank(severity) > severity_rank(previous_severity)
        ):
            notification_events.append(notification_snapshot({
                **persisted,
                "alerts": all_alerts,
            }))
    # Return unique incidents in input alert order.
    return list({incident["id"]: incident for incident in correlated}.values())
