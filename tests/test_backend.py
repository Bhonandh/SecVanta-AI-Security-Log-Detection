import os
import time

from database import store
from detections import engine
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


def test_detection_windows_follow_historical_event_timestamps(isolated_store):
    for _ in range(5):
        store.add_log(
            "192.0.2.21", "ssh_login", "admin", "failed",
            timestamp="2020-01-02 03:04:05",
        )

    detected = run_all()

    assert "brute_force" in {alert["alert_type"] for alert in detected}
    assert run_all() == []


def test_alert_cooldown_uses_event_timestamp(isolated_store, monkeypatch):
    wall_clock = store.now_ts
    monkeypatch.setattr(store, "now_ts", lambda: "2020-01-02 03:04:05")
    store.add_alert("brute_force", "HIGH", "192.0.2.22", "old event", "T1110", "Brute Force")
    monkeypatch.setattr(store, "now_ts", wall_clock)

    assert store.alert_exists_since("brute_force", "192.0.2.22", 2) is False
    assert store.alert_exists_since(
        "brute_force", "192.0.2.22", 2, reference_time="2020-01-02 03:04:05"
    ) is True


def test_web_payload_detectors_use_strict_decoded_signatures(isolated_store):
    store.add_log("192.0.2.31", "web_request", "-", "failed", "GET /search?q=%27")
    store.add_log("192.0.2.32", "web_request", "-", "failed", "GET /search?q=--")

    assert engine.detect_sql_injection() == []

    store.add_log(
        "192.0.2.33", "web_request", "-", "failed",
        "GET /search?q=%27+OR+1%3D1",
    )
    alerts = engine.detect_sql_injection()

    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "192.0.2.33"

    store.add_log(
        "192.0.2.34", "web_request", "-", "failed",
        "GET /comment?q=%3Cscript%3Ealert%281%29%3C/script%3E",
    )
    xss_alerts = engine.detect_xss()
    assert len(xss_alerts) == 1
    assert xss_alerts[0]["source_ip"] == "192.0.2.34"


def test_detection_errors_are_logged_without_exception_details(isolated_store, monkeypatch, caplog):
    def detect_brute_force():
        raise RuntimeError("secret-value")

    monkeypatch.setattr(engine, "detect_brute_force", detect_brute_force)

    run_all()

    assert "Detection function detect_brute_force failed" in caplog.text
    assert "secret-value" not in caplog.text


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