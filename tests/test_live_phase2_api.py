from dataclasses import replace
from datetime import datetime, timezone
import json

from fastapi.testclient import TestClient

import app as app_module
import live.anomaly as live_ml
from ai_engine.anomaly import AnomalyCore
from app import app
from config import settings
from database import store


def publish(ip="192.0.2.10", stamp="2026-01-02 12:00:00", score=8):
    result = {
        "source": "ssh_login", "source_ip": ip, "bucket_start": stamp,
        "bucket_end": "2026-01-02 12:01:00", "score": score, "model_score": None,
        "top_features": [{"feature": "event_count", "value": 10, "baseline": 1,
                          "explanation": "event count above baseline"}],
        "usernames": [], "anomalous": True,
    }
    with store.atomic():
        live_ml._publish(store.live_batch()["id"], result)


def test_phase2_endpoints_require_auth(isolated_store, monkeypatch):
    app.dependency_overrides.clear()
    monkeypatch.setattr(app_module, "settings", replace(settings, auth_username="analyst",
                                                       auth_password="long-test-password"))
    monkeypatch.setattr(app_module, "_auth_failures", {})
    with TestClient(app) as client:
        for path in ("/api/live/ml/status", "/api/live/anomalies", "/api/live/ai/status"):
            assert client.get(path).status_code == 401
        assert client.post("/api/live/ml/seed-baseline",
                           json={"source_ip": "192.0.2.1", "source": "ssh_login"}).status_code == 401
        assert client.put("/api/live/config", json={"ai_auto": True}).status_code == 401


def test_ml_status_and_demo_seed_gating_persist(client, monkeypatch):
    monkeypatch.delenv("SECVANTA_DEMO_MODE", raising=False)
    monkeypatch.delenv("SENTINEL_DEMO_MODE", raising=False)
    monkeypatch.setattr(live_ml._core, "_model", lambda: None)
    initial = client.get("/api/live/ml/status").json()
    assert initial["model"] == "mad_fallback" and initial["demo_mode"] is False
    assert initial["demo_seeded"] is False and initial["future_dated_events"] == 0
    body = {"source_ip": "192.0.2.10", "source": "ssh_login"}
    assert client.post("/api/live/ml/seed-baseline", json=body).status_code == 403
    assert client.post("/api/live/ml/seed-baseline", json={}).status_code == 403
    monkeypatch.setenv("SECVANTA_DEMO_MODE", "true")
    assert client.post("/api/live/ml/seed-baseline", json={"source_ip": "bad", "source": "ssh_login"}).status_code == 422
    assert client.post("/api/live/ml/seed-baseline", json=body).status_code == 200
    status = client.get("/api/live/ml/status").json()
    assert status["demo_mode"] is True and status["demo_seeded"] is True
    assert status["baseline_buckets"] >= status["warmup_required"]
    assert status["ready_entities"] >= 1
    with store._db() as conn:
        conn.execute("""INSERT INTO ml_state(singleton,future_events) VALUES(1,3)
                        ON CONFLICT(singleton) DO UPDATE SET future_events=3""")
    assert client.get("/api/live/ml/status").json()["future_dated_events"] == 3
    monkeypatch.setenv("SECVANTA_DEMO_MODE", "false")
    assert client.get("/api/live/ml/status").json()["demo_seeded"] is True


def test_anomaly_cursor_shapes_and_entity_drilldown(client, monkeypatch):
    monkeypatch.setattr(store, "now_ts", lambda: "2026-01-02 12:02:00")
    store.add_log("192.0.2.10", "ssh_login", "alice", "failed", timestamp="2026-01-02 12:00:00")
    with store._db() as conn:
        conn.execute("INSERT INTO ml_entities(source,source_ip,last_bucket) VALUES('ssh_login','192.0.2.10',0)")
    publish()
    first = client.get("/api/live/anomalies?since=0").json()
    assert len(first["items"]) == 1
    item = first["items"][0]
    assert item["source_ip"] == "192.0.2.10" and item["score"] == 8
    assert item["top_features"][0]["baseline"] == 1 and item["incident_id"]
    assert client.get(f"/api/live/anomalies?since={first['next_id']}").json()["items"] == []
    publish(ip="192.0.2.11")
    second = client.get(f"/api/live/anomalies?since={first['next_id']}").json()
    assert len(second["items"]) == 1 and second["items"][0]["source_ip"] == "192.0.2.11"
    assert client.get("/api/live/anomalies?since=-1").status_code == 422
    entity = client.get("/api/live/entities?minutes=5").json()["ips"][0]
    assert entity["latest_score"]["score"] == item["score"]
    breakdown = client.get("/api/live/series").json()["breakdown"]
    assert breakdown["ml"] == 2 and breakdown["rule"] == 0


def test_seed_reports_when_all_buckets_are_rule_tainted(client, monkeypatch):
    monkeypatch.setenv("SECVANTA_DEMO_MODE", "true")
    monkeypatch.setattr(live_ml._core, "clock", lambda: datetime(2026, 1, 2, 12, 0, tzinfo=timezone.utc))
    with store._db() as conn:
        conn.execute("INSERT INTO ml_rule_windows(source_ip,start,end) VALUES(?,?,?)",
                     ("192.0.2.10", 0, 4102444800))
    response = client.post("/api/live/ml/seed-baseline",
                           json={"source_ip": "192.0.2.10", "source": "ssh_login"})
    assert response.status_code == 400
    assert client.get("/api/live/ml/status").json()["demo_seeded"] is False


def test_normal_bucket_scores_are_available_and_evicted_with_entity(client, monkeypatch):
    monkeypatch.setattr(store, "now_ts", lambda: "2026-01-02 12:05:00")
    store.add_log("192.0.2.10", "ssh_login", "alice", "success", timestamp="2026-01-02 12:04:10")
    detector = AnomalyCore(clock=lambda: datetime(2026, 1, 2, 12, 5, tzinfo=timezone.utc), min_baseline=2)
    monkeypatch.setattr(detector, "_model", lambda: None)
    events = [{"timestamp": f"2026-01-02 12:0{minute}:10", "source_ip": "192.0.2.10",
               "event_type": "ssh_login", "username": "alice", "status": "success"}
              for minute in range(5)]
    batch_id = store.live_batch()["id"]
    detector.process(events, on_closed=lambda result: live_ml._publish(batch_id, result))
    entity = client.get("/api/live/entities?minutes=5").json()["ips"][0]
    assert entity["latest_score"]["score"] == 0
    assert entity["latest_score"]["timestamp"] == "2026-01-02 12:03:00"
    assert client.get("/api/live/anomalies").json()["items"] == []
    with store._db() as conn:
        conn.execute("DELETE FROM ml_entities WHERE source='ssh_login' AND source_ip='192.0.2.10'")
        assert conn.execute("SELECT COUNT(*) FROM ml_entity_scores").fetchone()[0] == 0


def test_ai_status_reports_saved_counts_and_switch(client, monkeypatch):
    monkeypatch.setenv("SECVANTA_AI_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setattr(store, "now_ts", lambda: "2026-01-02 12:00:00")
    store.save_analysis(None, {"label": "Rule-based fallback"}, provider="fallback")
    with store._db() as conn:
        conn.execute("""INSERT INTO ai_analyses(incident_id,provider,result_json,created_at)
                        VALUES(NULL,'gemini','{}','2026-01-02 10:00:00')""")
        conn.execute("""INSERT INTO ai_analyses(incident_id,provider,result_json,created_at)
                        VALUES(NULL,'gemini','{}','2026-01-02 13:00:00')""")
    status = client.get("/api/live/ai/status").json()
    assert status["provider"] == "gemini" and status["configured"] is False
    assert status["queue_depth"] == 0 and status["ai_auto"] is False
    assert status["analyses_last_hour"] == status["fallback_count"] == 1
    assert status["last_provider"] == "gemini"
    assert status["last_analysis_time"] == "2026-01-02 13:00:00"
    assert "api_key" not in json.dumps(status)
    assert client.put("/api/live/config", json={"ai_auto": True}).json()["ai_auto"] is True
    assert client.get("/api/live/ai/status").json()["ai_auto"] is True
    assert client.put("/api/live/config", json={"ai_auto": False}).json()["ai_auto"] is False
