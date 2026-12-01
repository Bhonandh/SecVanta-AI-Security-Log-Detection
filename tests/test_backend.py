import os
import time

from database import store
from detections.engine import run_all


def test_storage_persists_logs_and_resolves_alerts(isolated_store):
    log = store.add_log("192.0.2.10", "ssh_login", "operator", "failed")
    alert = store.add_alert("brute_force", "HIGH", log["source_ip"], "test", "T1110", "Brute Force")

    assert store.get_logs()[0]["id"] == log["id"]
    assert store.resolve_alert(alert["id"]) is True
    assert store.get_alerts(resolved=True)[0]["id"] == alert["id"]
    assert store.get_logs(limit=0) == []


def test_detection_engine_flags_brute_force_and_sql_injection(isolated_store):
    for _ in range(5):
        store.add_log("192.0.2.20", "ssh_login", "admin", "failed")
    store.add_log("192.0.2.30", "web_request", "-", "failed", "GET /search?q=UNION SELECT")

    detected = run_all()

    assert {alert["alert_type"] for alert in detected} >= {"brute_force", "sql_injection"}


def test_utc_timestamps_are_compared_as_utc(isolated_store):
    previous_tz = os.environ.get("TZ")
    try:
        os.environ["TZ"] = "Asia/Tokyo"
        time.tzset()
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() - 30))
        store.add_log("192.0.2.77", "ssh_login", "operator", "failed", timestamp=timestamp)

        assert len(store.get_logs_since(2)) == 1
    finally:
        if previous_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = previous_tz
        time.tzset()