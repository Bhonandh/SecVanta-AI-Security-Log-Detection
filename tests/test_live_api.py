from dataclasses import replace
from datetime import datetime, timedelta, timezone
import time

import pytest
from fastapi.testclient import TestClient

import app as app_module
from app import app, require_auth
from config import settings
from database import store
from live.tailer import MAX_READ_BYTES


def lines(ip="192.0.2.80", count=5):
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return [f"{stamp} host sshd[{index}]: Failed password for admin from {ip} port {40000 + index} ssh2"
            for index in range(count)]


def wait_status(client, predicate):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        response = client.get("/api/live/status")
        assert response.status_code == 200
        result = response.json()
        if predicate(result):
            return result
        if result["last_error"]:
            raise AssertionError(result["last_error"])
        time.sleep(0.05)
    raise AssertionError(f"Live status did not converge: {result}")


def test_all_live_routes_require_auth(isolated_store, monkeypatch):
    monkeypatch.setattr(app_module, "settings", replace(settings, auth_username="analyst", auth_password="long-test-password"))
    monkeypatch.setattr(app_module, "_auth_failures", {})
    app.dependency_overrides.clear()
    with TestClient(app) as client:
        requests = [
            ("POST", "/api/live/start"),
            ("POST", "/api/live/stop"),
            ("GET", "/api/live/status"),
            ("PUT", "/api/live/config"),
            ("GET", "/api/live/feed"),
            ("GET", "/api/live/incidents"),
            ("GET", "/api/live/entities"),
            ("GET", "/api/live/series"),
        ]
        for method, url in requests:
            assert client.request(method, url, json={"files": []} if method == "PUT" else None).status_code == 401
        assert client.put("/api/live/config", json={"files": []}, headers={"Origin": "https://evil.example"}).status_code == 403


def _offset(timestamp, seconds):
    value = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return (value + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")


def test_live_entities_validate_window_and_ignore_far_future_events(client, monkeypatch):
    wall_clock = "2026-01-02 12:00:00"
    monkeypatch.setattr(store, "now_ts", lambda: wall_clock)
    anchor = _offset(wall_clock, 4 * 60)
    for _ in range(3):
        store.add_log("192.0.2.10", "ssh_login", "alice", "failed", path="/admin",
                      timestamp=_offset(anchor, -60))
    for _ in range(2):
        store.add_log("192.0.2.11", "ssh_login", "bob", "failed", path="/login",
                      timestamp=_offset(anchor, -60))
    store.add_log("192.0.2.99", "ssh_login", "latest", "failed", path="/latest", timestamp=anchor)
    store.add_log("192.0.2.20", "ssh_login", "stale", "failed", path="/stale",
                  timestamp=_offset(anchor, -301))
    store.add_log("192.0.2.250", "ssh_login", "future", "failed", path="/future",
                  timestamp=_offset(wall_clock, 6 * 60))
    for index in range(12):
        store.add_log(f"198.51.100.{index + 1}", "ssh_login", f"user-{index}",
                      "failed", path=f"/path-{index}", timestamp=_offset(anchor, -120))

    for minutes in (5, 15, 60):
        response = client.get(f"/api/live/entities?minutes={minutes}")
        assert response.status_code == 200
    result = client.get("/api/live/entities?minutes=5").json()
    assert result["anchor"] == anchor
    assert len(result["ips"]) == len(result["users"]) == len(result["paths"]) == 10
    assert result["ips"][0] == {"value": "192.0.2.10", "count": 3}
    assert "192.0.2.20" not in {item["value"] for item in result["ips"]}
    assert "192.0.2.250" not in {item["value"] for item in result["ips"]}
    assert client.get("/api/live/entities?minutes=1").status_code == 422


def test_live_series_returns_minute_buckets_for_lines_and_alerts(client, monkeypatch):
    wall_clock = "2026-01-02 12:00:00"
    monkeypatch.setattr(store, "now_ts", lambda: wall_clock)
    anchor = _offset(wall_clock, 2 * 60)
    for _ in range(2):
        store.add_log("192.0.2.10", "ssh_login", "alice", "failed",
                      timestamp=_offset(wall_clock, 60))
    store.add_log("192.0.2.11", "ssh_login", "bob", "failed", timestamp=anchor)
    store.add_log("192.0.2.12", "ssh_login", "future", "failed",
                  timestamp=_offset(wall_clock, 6 * 60))
    store.add_alert("brute_force", "HIGH", "192.0.2.10", "SSH failures",
                    "T1110", "Brute Force", event_timestamp=_offset(wall_clock, 60))
    store.add_alert("brute_force", "HIGH", "192.0.2.11", "SSH failures",
                    "T1110", "Brute Force", event_timestamp=anchor)

    response = client.get("/api/live/series?minutes=60")
    assert response.status_code == 200
    result = response.json()
    assert result["anchor"] == anchor
    assert len(result["points"]) == 60
    points = {item["minute"]: item for item in result["points"]}
    assert points["2026-01-02 12:01:00"] == {
        "minute": "2026-01-02 12:01:00", "lines": 2, "alerts": 1,
    }
    assert points["2026-01-02 12:02:00"] == {
        "minute": "2026-01-02 12:02:00", "lines": 1, "alerts": 1,
    }
    assert sum(item["lines"] for item in result["points"]) == 3
    assert client.get("/api/live/series?minutes=5").status_code == 422


def test_live_incidents_are_scoped_to_the_persistent_live_batch(isolated_store, monkeypatch):
    from incidents.service import correlate_alerts

    clock = {"value": "2026-01-02 11:59:00"}
    monkeypatch.setattr(store, "now_ts", lambda: clock["value"])
    old_alert = store.add_alert(
        "brute_force", "HIGH", "192.0.2.10", "Old alert", "T1110", "Brute Force",
        event_timestamp=clock["value"],
    )
    old_incident = correlate_alerts([old_alert])[0]
    clock["value"] = "2026-01-02 12:00:00"
    batch = store.live_batch()
    store.link_analysis_alert(batch["id"], old_alert["id"])

    live_alert = store.add_alert(
        "brute_force", "HIGH", "192.0.2.20", "Live alert", "T1110", "Brute Force",
        event_timestamp=clock["value"],
    )
    live_incident = correlate_alerts([live_alert])[0]
    store.link_analysis_alert(batch["id"], live_alert["id"])

    app.dependency_overrides[require_auth] = lambda: "test-analyst"
    try:
        with TestClient(app) as first:
            first_result = first.get("/api/live/incidents").json()
            assert [item["id"] for item in first_result] == [live_incident["id"]]
            report = first.get("/api/reports/json?scope=live")
            assert report.status_code == 200
            assert [item["id"] for item in report.json()["incidents"]] == [live_incident["id"]]
            assert "live-session" in report.headers["content-disposition"]
        with TestClient(app) as restarted:
            second_result = restarted.get("/api/live/incidents").json()
            assert [item["id"] for item in second_result] == [live_incident["id"]]
            assert store.live_batch()["id"] == batch["id"]
    finally:
        app.dependency_overrides.clear()
    assert old_incident["id"] not in {item["id"] for item in first_result}


def test_config_lifecycle_status_and_live_only_feed(client, isolated_store, monkeypatch):
    root = isolated_store / "logs"
    root.mkdir()
    monkeypatch.setenv("SECVANTA_LIVE_LOG_DIR", str(root))
    data = "\n".join(lines() + ["not a valid ssh log"]) + "\n"
    path = root / "auth.log"
    path.write_text(data)
    config = {"files": [{"path": "auth.log", "source": "ssh"}]}
    assert client.put("/api/live/config", json={"files": [{"path": "../bad", "source": "ssh"}]}).status_code == 400
    assert client.put("/api/live/config", json=config).status_code == 200
    assert client.get("/api/live/status").json()["running"] is False
    assert client.post("/api/live/start").status_code == 200
    assert client.put("/api/live/config", json=config).status_code == 409
    status = wait_status(client, lambda item: item["lines_processed"] == 6)
    assert status["running"] is True
    assert status["files"][0]["offset"] == len(data.encode())
    assert status["files"][0]["file_line_number"] == 6
    assert status["files"][0]["lines_processed"] == 6
    assert status["files"][0]["parse_errors"] == 1
    assert status["lag_bytes"] == 0
    assert status["parse_errors"] == 1
    assert status["last_event_time"]
    assert status["alerts_created"] >= 1
    store.add_live_ingestion_event("auth.log", "rotation", "Rotated source")
    store.add_live_ingestion_event("auth.log", "truncation", "Truncated source", possible_gap=True)
    source_status = client.get("/api/live/status").json()["files"][0]
    assert source_status["rotations"] == 1
    assert source_status["truncations"] == 1
    assert source_status["possible_gap"] is True
    feed = client.get("/api/live/feed?since=0").json()
    assert any(item["alert"]["alert_type"] == "brute_force" and item["incident"]
               and item["alert"]["mitre_id"] == "T1110" for item in feed["items"])
    assert client.get(f"/api/live/feed?since={feed['next_id']}").json()["items"] == []
    manual = client.post("/api/analysis?source=ssh", json={"text": "\n".join(lines("192.0.2.81"))})
    assert manual.status_code == 201
    assert client.get(f"/api/live/feed?since={feed['next_id']}").json()["items"] == []
    assert client.post("/api/live/stop").json()["running"] is False
    assert store.get_live_configuration()["running"] is False


def test_live_service_uses_live_directory_alias_precedence(isolated_store, tmp_path, monkeypatch):
    from live.service import LiveManager

    legacy_root = tmp_path / "legacy"
    current_root = tmp_path / "current"
    legacy_root.mkdir()
    current_root.mkdir()
    (legacy_root / "legacy.log").touch()
    monkeypatch.delenv("SECVANTA_LIVE_LOG_DIR", raising=False)
    monkeypatch.setenv("SENTINEL_LIVE_LOG_DIR", str(legacy_root))
    files = [{"path": "legacy.log", "source": "ssh"}]
    assert LiveManager._files_status(files, None)[0]["missing"] is False
    monkeypatch.setenv("SECVANTA_LIVE_LOG_DIR", str(current_root))
    assert LiveManager._files_status(files, None)[0]["missing"] is True


def test_lifespan_resumes_monitoring_after_restart(isolated_store, monkeypatch):
    root = isolated_store / "logs"
    root.mkdir()
    monkeypatch.setenv("SECVANTA_LIVE_LOG_DIR", str(root))
    path = root / "auth.log"
    entries = lines(count=2)
    path.write_text(entries[0] + "\n")
    app.dependency_overrides[require_auth] = lambda: "test-analyst"
    try:
        with TestClient(app) as first:
            assert first.put("/api/live/config", json={"files": [{"path": "auth.log", "source": "ssh"}]}).status_code == 200
            assert first.post("/api/live/start").status_code == 200
            wait_status(first, lambda item: item["lines_processed"] == 1)
        with path.open("a") as out:
            out.write(entries[1] + "\n")
        with TestClient(app) as second:
            status = wait_status(second, lambda item: item["lines_processed"] == 2)
            assert status["running"] is True
            assert len(store.get_logs()) == 2
            assert second.post("/api/live/stop").status_code == 200
    finally:
        app.dependency_overrides.clear()


def test_worker_failure_is_visible_and_stops_monitoring(client, isolated_store, monkeypatch):
    root = isolated_store / "logs"
    root.mkdir()
    monkeypatch.setenv("SECVANTA_LIVE_LOG_DIR", str(root))
    (root / "auth.log").write_bytes(b"x" * (MAX_READ_BYTES + 1))
    assert client.put("/api/live/config", json={"files": [{"path": "auth.log", "source": "ssh"}]}).status_code == 200
    assert client.post("/api/live/start").status_code == 200
    status = wait_status(client, lambda item: bool(item["last_error"]))
    assert "Unterminated" in status["last_error"]
    status = client.post("/api/live/stop").json()
    assert not status["running"]
    assert store.get_live_configuration()["running"] is False


def test_oversized_line_is_quarantined_without_stopping_other_sources(client, isolated_store, monkeypatch):
    root = isolated_store / "logs"
    root.mkdir()
    monkeypatch.setenv("SECVANTA_LIVE_LOG_DIR", str(root))
    (root / "oversized.log").write_bytes(b"x" * (MAX_READ_BYTES + 1))
    (root / "auth.log").write_text(lines(count=1)[0] + "\n")
    config = {"files": [
        {"path": "oversized.log", "source": "ssh"},
        {"path": "auth.log", "source": "ssh"},
    ]}
    assert client.put("/api/live/config", json=config).status_code == 200
    assert client.post("/api/live/start").status_code == 200

    status = wait_status(client, lambda item: item["lines_processed"] == 1)
    assert status["running"] is True
    assert "oversized" in status["last_error"].lower()
    oversized = next(item for item in status["files"] if item["path"] == "oversized.log")
    assert oversized["oversized_lines"] == 1
    assert oversized["offset"] == MAX_READ_BYTES + 1
    assert store.get_live_ingestion_events()[-1]["kind"] == "oversized_line"
    assert client.post("/api/live/stop").json()["running"] is False


@pytest.mark.parametrize(
    "url",
    [
        f"/api/dashboard/records?kind=events&offset={2**63}",
        f"/api/analysis?offset={2**63}",
        f"/api/live/feed?since={2**63}",
        f"/api/live/anomalies?since={2**63}",
    ],
)
def test_large_pagination_cursors_return_422(client, url):
    assert client.get(url).status_code == 422
