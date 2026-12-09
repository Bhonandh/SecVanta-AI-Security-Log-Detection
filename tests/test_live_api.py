from dataclasses import replace
from datetime import datetime, timezone
import time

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
        ]
        for method, url in requests:
            assert client.request(method, url, json={"files": []} if method == "PUT" else None).status_code == 401
        assert client.put("/api/live/config", json={"files": []}, headers={"Origin": "https://evil.example"}).status_code == 403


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
    assert status["lag_bytes"] == 0
    assert status["parse_errors"] == 1
    assert status["last_event_time"]
    assert status["alerts_created"] >= 1
    feed = client.get("/api/live/feed?since=0").json()
    assert any(item["alert"]["alert_type"] == "brute_force" and item["incident"]
               and item["alert"]["mitre_id"] == "T1110" for item in feed["items"])
    assert client.get(f"/api/live/feed?since={feed['next_id']}").json()["items"] == []
    manual = client.post("/api/analysis?source=ssh", json={"text": "\n".join(lines("192.0.2.81"))})
    assert manual.status_code == 201
    assert client.get(f"/api/live/feed?since={feed['next_id']}").json()["items"] == []
    assert client.post("/api/live/stop").json()["running"] is False
    assert store.get_live_configuration()["running"] is False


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
