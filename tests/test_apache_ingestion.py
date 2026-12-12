from datetime import datetime, timezone
from io import BytesIO

import pytest

from collectors.collector import parse_apache_access_log_text
from database import store
from detections import engine


def _apache_line(path="/index.html", *, ip="192.0.2.30", method="GET", status=200,
                 username="-", agent="Mozilla/5.0"):
    stamp = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - {username} [{stamp}] "{method} {path} HTTP/1.1" {status} 123 "-" "{agent}"'


def _add_apache(path, *, ip="192.0.2.31", method="GET", status=200, raw=None):
    raw = raw or _apache_line(path, ip=ip, method=method, status=status)
    parsed, errors, _, _ = parse_apache_access_log_text(raw)
    assert not errors
    event = parsed[0]
    return store.add_log(
        event["source_ip"], event["event_type"], event["username"], event["status"],
        event["raw_log"], timestamp=event["timestamp"], method=event["method"],
        path=event["path"], status_code=event["status_code"], user_agent=event["user_agent"],
    )


def test_apache_parser_normalizes_combined_and_common_records():
    combined = _apache_line("/products?id=7", username="analyst", agent="Test Agent/1.0")
    common = combined.rsplit(" \"-\" \"Test Agent/1.0\"", 1)[0]

    events, errors, ignored, lines_read = parse_apache_access_log_text(combined + "\n" + common)

    assert errors == []
    assert ignored == 0
    assert lines_read == 2
    assert events[0]["source_ip"] == "192.0.2.30"
    assert events[0]["method"] == "GET"
    assert events[0]["path"] == "/products?id=7"
    assert events[0]["status_code"] == 200
    assert events[0]["username"] == "analyst"
    assert events[0]["user_agent"] == "Test Agent/1.0"
    assert events[0]["event_type"] == "apache_access"
    assert events[0]["timestamp"].endswith(datetime.now(timezone.utc).strftime("%H:%M:%S"))
    assert events[0]["raw_log"] == combined
    assert events[1]["user_agent"] == ""


def test_apache_paste_ingestion_returns_malformed_lines_and_runs_detection(client):
    attack = _apache_line("/search?q=1%20UNION%20SELECT%20password", status=403)
    text = "\n".join([attack, "not an Apache record", _apache_line("/health")])

    response = client.post("/api/ingest/apache", json={"text": text})

    assert response.status_code == 200
    result = response.json()
    assert result["lines_read"] == 3
    assert result["ingested"] == 2
    assert result["duplicates"] == 0
    assert result["ignored"] == 0
    assert [error["line"] for error in result["errors"]] == [2]
    assert "apache_sql_injection" in {alert["alert_type"] for alert in store.get_alerts()}
    event = next(log for log in store.get_logs() if log["path"].startswith("/search"))
    assert event["status_code"] == 403
    assert event["user_agent"] == "Mozilla/5.0"


def test_apache_file_upload_and_reprocessing_are_deduplicated(client):
    line = _apache_line("/index.php?id=1%20UNION%20SELECT%20x", ip="192.0.2.41")
    first = client.post("/api/ingest/apache", files={"file": ("access.log", BytesIO(line.encode()), "text/plain")})
    alert = store.get_alerts()[0]
    assert store.resolve_alert(alert["id"]) is True
    second = client.post(
        "/api/ingest/apache",
        files={"file": ("access.log", BytesIO(line.encode()), "text/plain")},
    )

    assert first.json()["ingested"] == 1
    assert first.json()["alerts_created"] == 1
    assert second.json()["ingested"] == 0
    assert second.json()["duplicates"] == 1
    assert second.json()["alerts_created"] == 0
    assert len(store.get_logs()) == 1
    assert len(store.get_alerts(resolved=True)) == 1


@pytest.mark.parametrize(
    ("path", "detector", "alert_type"),
    [
        ("/search?q=1%20UNION%20SELECT%20secret", engine.detect_apache_sql_injection, "apache_sql_injection"),
        ("/comment?q=%3Cscript%3Ealert(1)%3C/script%3E", engine.detect_apache_xss, "apache_xss"),
        ("/%2e%2e/%2e%2e/etc/passwd", engine.detect_apache_traversal_lfi, "apache_traversal_lfi"),
    ],
)
def test_apache_payload_detectors_attach_evidence_and_remediation(isolated_store, path, detector, alert_type):
    _add_apache(path)

    alerts = detector()

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["alert_type"] == alert_type
    assert alert["severity"] in {"HIGH", "MEDIUM"}
    assert alert["confidence"] == "HIGH"
    assert alert["mitre_id"]
    assert alert["evidence"][0]["raw_log"]
    assert path in alert["affected_paths"]
    assert alert["remediation"]
    assert detector() == []


def test_apache_sensitive_paths_methods_404_and_abnormal_activity(isolated_store, monkeypatch):
    from config import load_settings

    for name in ("SECVANTA_APACHE_REQUEST_THRESHOLD", "SENTINEL_APACHE_REQUEST_THRESHOLD",
                 "SECVANTA_APACHE_ACTIVITY_WINDOW", "SENTINEL_APACHE_ACTIVITY_WINDOW"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(engine, "settings", load_settings())
    ip = "192.0.2.55"
    for path in ("/.env", "/.git/config", "/wp-admin/"):
        _add_apache(path, ip=ip, status=404)
    _add_apache("/trace", ip="192.0.2.56", method="TRACE", status=200)
    for index in range(10):
        _add_apache(f"/missing-{index}", ip="192.0.2.57", status=404)
    for index in range(60):
        _add_apache(f"/api/{index}", ip="192.0.2.58", status=200)
    assert not any(alert["alert_type"] == "apache_request_burst" for alert in engine.detect_apache_abnormal_activity())
    for index in range(60, 300):
        _add_apache(f"/api/{index}", ip="192.0.2.58", status=200)
    for index in range(20):
        _add_apache(f"/error/{index}", ip="192.0.2.59", status=500)

    detected = engine.run_all()
    types = {alert["alert_type"] for alert in detected}

    assert "apache_sensitive_path_probing" in types
    assert "apache_suspicious_method" in types
    assert "apache_404_burst" in types
    assert "apache_request_burst" in types
    assert "apache_server_error_burst" in types


def test_apache_parser_reports_invalid_ip_and_timestamp():
    invalid_ip = _apache_line(ip="999.1.1.1")
    invalid_time = "192.0.2.1 - - [bad-date] \"GET / HTTP/1.1\" 200 1 \"-\" \"ua\""

    events, errors, _, _ = parse_apache_access_log_text(invalid_ip + "\n" + invalid_time)

    assert events == []
    assert [error["line"] for error in errors] == [1, 2]