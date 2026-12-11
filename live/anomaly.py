"""Durable handoff from live rule detection to anomaly scoring."""
import hashlib
import json
import threading
from datetime import datetime, timedelta, timezone

from ai_engine.anomaly import AnomalyCore
from ai_engine.triage import enqueue as enqueue_triage
from database import store
from incidents.service import correlate_alerts
from notifications.webhook import enqueue_notifications

ML_COOLDOWN_MINUTES = 5
_drain_lock = threading.Lock()
_notification_context = threading.local()
_core = AnomalyCore()


def status():
    result = _core.status()
    with store._db() as conn:
        result["demo_seeded"] = conn.execute(
            "SELECT 1 FROM meta WHERE key='ml_demo_seeded'"
        ).fetchone() is not None
    return result


def seed_baseline(source_ip, source):
    _core.seed_baseline(source_ip, source=source)


def rule_windows(alerts):
    windows = set()
    for alert in alerts:
        found = False
        for item in alert.get("evidence", []):
            if not isinstance(item, dict) or not item.get("source_ip") or not item.get("timestamp"):
                continue
            stamp = datetime.strptime(item["timestamp"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            start = stamp.replace(second=0, microsecond=0)
            windows.add((item["source_ip"], start))
            found = True
        if not found:
            timestamp = alert.get("event_timestamp") or alert.get("timestamp")
            if timestamp:
                stamp = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                for ip in alert.get("affected_ips") or alert.get("source_ip", "").split(","):
                    if ip:
                        windows.add((ip, stamp.replace(second=0, microsecond=0)))
    return [
        {"source_ip": ip, "start": start.strftime("%Y-%m-%d %H:%M:%S"),
         "end": (start + timedelta(minutes=1)).strftime("%Y-%m-%d %H:%M:%S")}
        for ip, start in sorted(windows)
    ]


def _publish(batch_id, result):
    notification_events = getattr(_notification_context, "events", None)
    if notification_events is None:
        notification_events = []
    store.save_live_ml_score(result)
    if not result["anomalous"]:
        return
    ip = result["source_ip"]
    timestamp = result["bucket_start"]
    fingerprint = hashlib.sha256(json.dumps(
        ["ml_anomaly", result["source"], ip, timestamp], separators=(",", ":")
    ).encode()).hexdigest()
    if (store.alert_exists_fingerprint(fingerprint)
            or store.ml_alert_exists_near(ip, timestamp, ML_COOLDOWN_MINUTES)):
        return
    evidence = [{
        "timestamp": timestamp, "source_ip": ip, "event_type": result["source"],
        "bucket_end": result["bucket_end"], "score": result["score"],
        "model_score": result["model_score"], "top_features": result["top_features"],
    }]
    alert = store.add_alert(
        "ml_anomaly", "MEDIUM", ip,
        f"Behavioral anomaly for {ip} (score {result['score']:.2f})",
        "", "", evidence=evidence, affected_ips=[ip], affected_users=result["usernames"],
        confidence="MEDIUM", fingerprint=fingerprint, event_timestamp=timestamp,
        detection_source="ml",
    )
    existing_ids = {item["id"] for item in store.get_incidents(limit=1000)}
    incidents = correlate_alerts(
        [alert], notification_events=notification_events,
    )
    relation = "existing" if incidents and incidents[0]["id"] in existing_ids else "new"
    store.link_analysis_alert(batch_id, alert["id"], relation)
    for incident in incidents:
        enqueue_triage(incident["id"])
    store.snapshot_analysis_incidents(batch_id, only_missing=True)


def drain():
    """Consume committed live work and recover pending buckets after restart."""
    notification_events = []
    with _drain_lock:
        _notification_context.events = notification_events
        try:
            while (job := store.next_live_ml_job()) is not None:
                def staged(late_count):
                    if late_count:
                        store.add_live_ingestion_event(
                            job["path"], "ml_late_event",
                            f"{late_count} event(s) arrived after their anomaly bucket closed; "
                            "the events remain in the log store but were not scored",
                        )
                    store.finish_live_ml_job(job["id"])

                _core.process(
                    job["events"], rule_windows=job["windows"], skip_late=True, retract_rules=True,
                    on_staged=staged,
                    on_closed=lambda result: _publish(job["batch_id"], result),
                )
            if store.has_pending_ml_events():
                batch_id = store.live_batch()["id"]
                _core.process(on_closed=lambda result: _publish(batch_id, result))
        finally:
            del _notification_context.events
    enqueue_notifications(notification_events)
