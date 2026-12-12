"""Baseline tests for the existing Flask, JSON-store, and detection behavior."""
import json
import sqlite3

import pytest

from ai_engine import analyst
from database import store
from detections import engine
from intelligence import intel


def test_json_storage_persistence_order_filters_and_ids(isolated_store):
    first = store.add_log("192.0.2.1", "ssh_login", "alice", "failed")
    second = store.add_log("192.0.2.2", "web_request", "-", "success", "GET /")
    alert = store.add_alert("brute_force", "HIGH", first["source_ip"], "attempts", "T1110", "Brute Force")
    store.add_alert("port_scan", "MEDIUM", second["source_ip"], "probes", "T1046", "Discovery")

    assert first["id"] == 1
    assert second["id"] == 2
    assert [row["id"] for row in store.get_logs(limit=1)] == [second["id"]]
    assert store.get_logs(limit=0) == []
    assert [row["alert_type"] for row in store.get_alerts(severity="HIGH")] == ["brute_force"]
    assert store.alert_exists_since("brute_force", first["source_ip"], 5)
    assert not store.alert_exists_since("port_scan", first["source_ip"], 5)

    with sqlite3.connect(isolated_store / "sentinel.sqlite3") as connection:
        assert connection.execute("SELECT COUNT(*) FROM logs").fetchone()[0] == 2
        assert connection.execute("SELECT id FROM alerts WHERE id=?", (alert["id"],)).fetchone()[0] == alert["id"]


def test_json_storage_resolution_bulk_resolution_and_intel_upsert(isolated_store):
    first = store.add_alert("one", "HIGH", "192.0.2.1", "one", "T1", "one")
    second = store.add_alert("two", "LOW", "192.0.2.2", "two", "T2", "two")

    assert store.resolve_alert(first["id"]) is True
    assert store.resolve_alert(999) is False
    assert store.resolve_bulk([second["id"], 999]) == 1
    assert store.get_alerts(resolved=False) == []
    assert len(store.get_alerts(resolved=True)) == 2

    store.save_intel("192.0.2.9", False, 0, "Unknown", "mock")
    store.save_intel("192.0.2.9", True, 80, "US", "test-provider")
    history = store.get_intel_all()
    assert len(history) == 1
    assert history[0]["is_malicious"] is True
    assert history[0]["reputation_score"] == 80
    assert history[0]["source"] == "test-provider"


@pytest.mark.parametrize(
    ("detector", "expected_type", "logs"),
    [
        (engine.detect_brute_force, "brute_force", [("ssh_login", "failed", "-") for _ in range(5)]),
        (engine.detect_port_scan, "port_scan", [("port_scan", "failed", "-") for _ in range(10)]),
        (engine.detect_malware_ioc, "malware_ioc", [("web_request", "success", "-")]),
        (engine.detect_sql_injection, "sql_injection", [("web_request", "failed", "GET /?q=UNION SELECT")]),
        (engine.detect_xss, "xss_attempt", [("web_request", "failed", "GET /?q=<script>alert(1)</script>")]),
        (engine.detect_privilege_escalation, "privilege_escalation", [("sudo_attempt", "failed", "sudo su -")]),
        (engine.detect_lateral_movement, "lateral_movement", [("ssh_login", "success", f"user{i}") for i in range(3)]),
        (engine.detect_data_exfiltration, "data_exfiltration", [("data_transfer", "success", "bytes=5000000")]),
    ],
)
def test_each_detection_engine_creates_expected_alert(isolated_store, detector, expected_type, logs):
    source_ip = "45.33.32.156" if detector is engine.detect_malware_ioc else "192.0.2.40"
    for event_type, status, raw_log in logs:
        username = raw_log if event_type == "ssh_login" and raw_log.startswith("user") else "operator"
        store.add_log(source_ip, event_type, username, status, raw_log)

    alerts = detector(extra_ips=[source_ip]) if detector is engine.detect_malware_ioc else detector()

    assert [alert["alert_type"] for alert in alerts] == [expected_type]
    assert alerts[0]["source_ip"] == source_ip
    assert alerts[0]["mitre_id"]
    assert alerts[0]["evidence"]
    assert alerts[0]["severity"]
    assert alerts[0]["confidence"]
    assert alerts[0]["remediation"]


def test_api_health_stats_logs_and_alert_filter_shapes(client):
    log = store.add_log("192.0.2.10", "ssh_login", "operator", "failed")
    alert = store.add_alert("brute_force", "HIGH", log["source_ip"], "attempts", "T1110", "Brute Force")

    health = client.get("/api/health")
    assert health.status_code == 200
    assert set(health.json()) == {"status", "ts"}
    assert health.json()["status"] == "ok"

    stats = client.get("/api/stats").json()
    assert set(stats) == {"total_logs", "total_alerts", "critical_alerts", "high_alerts", "open_incidents", "recent_logs", "resolved_today"}
    assert stats["total_logs"] == 1
    assert stats["total_alerts"] == 1

    alerts = client.get("/api/alerts?severity=HIGH").json()
    logs = client.get("/api/logs?limit=1").json()
    assert alerts[0]["id"] == alert["id"]
    assert logs[0]["id"] == log["id"]
    assert {"id", "timestamp", "source_ip", "event_type", "username", "status", "raw_log"} <= set(logs[0])


def test_api_ingest_resolve_bulk_resolve_and_analyze(client, monkeypatch):
    monkeypatch.setattr(analyst, "GROQ_API_KEY", "")
    ingested = client.post("/api/ingest", json={
        "source_ip": "192.0.2.20", "event_type": "ssh_login", "username": "admin",
        "status": "success", "raw_log": "accepted",
    })
    assert ingested.status_code == 200
    assert set(ingested.json()) == {"id", "alerts_created", "batch_id"}
    assert ingested.json()["id"] == 1

    alert = store.add_alert("brute_force", "HIGH", "192.0.2.20", "test", "T1110", "Brute Force")
    analysis = client.get(f"/api/alerts/{alert['id']}/analyze")
    assert analysis.status_code == 200
    assert {"summary", "risk", "actions", "confidence", "ioc_type", "source", "mitre_id", "tactic", "mitre_url"} <= set(analysis.json())
    assert analysis.json()["source"] == "rule_based"
    assert client.get("/api/alerts/999/analyze").status_code == 404
    assert client.get("/api/alerts/999/analyze").json() == {"error": "Not found"}

    assert client.post(f"/api/alerts/{alert['id']}/resolve").json() == {"ok": True}
    assert store.get_alerts(resolved=True)[0]["id"] == alert["id"]
    second = store.add_alert("port_scan", "MEDIUM", "192.0.2.21", "test", "T1046", "Discovery")
    bulk = client.post("/api/alerts/bulk-resolve", json={"ids": [second["id"], 999]})
    assert bulk.status_code == 200
    assert bulk.json() == {"resolved": 1}


@pytest.mark.parametrize(
    ("attack_type", "expected_alerts"),
    [
        ("brute_force", 1), ("port_scan", 1), ("malware", 1),
        ("sql_injection", 1), ("xss", 1), ("privilege_escalation", 1),
        ("lateral_movement", 1), ("data_exfiltration", 1), ("mixed", 8),
    ],
)
def test_simulation_api_flow(client, attack_type, expected_alerts):
    response = client.post("/api/simulate", json={"type": attack_type})

    assert response.status_code == 200
    result = response.json()
    assert result == {"type": attack_type, "alerts_created": expected_alerts, "batch_id": result["batch_id"]}
    assert client.get(f"/api/analysis/{result['batch_id']}").json()["events"]
    assert len(store.get_alerts()) == expected_alerts
    assert store.get_logs()
    assert all(alert["evidence"] for alert in store.get_alerts())

    repeated = client.post("/api/simulate", json={"type": attack_type})
    assert repeated.status_code == 200
    assert repeated.json()["alerts_created"] == expected_alerts
    assert len(store.get_alerts()) == expected_alerts * 2


def test_simulation_rejects_unknown_attack(client):
    response = client.post("/api/simulate", json={"type": "not-an-attack"})

    assert response.status_code == 400
    assert response.json() == {"error": "Unknown attack type: not-an-attack"}


def test_intelligence_api_mock_fallback_and_history(client, monkeypatch):
    monkeypatch.setattr(intel, "VT_KEY", "")
    monkeypatch.setattr(intel, "ABUSE_KEY", "")
    monkeypatch.setattr(intel, "_check_virustotal", lambda _ip: pytest.fail("unexpected VirusTotal request"))
    monkeypatch.setattr(intel, "_check_abuseipdb", lambda _ip: pytest.fail("unexpected AbuseIPDB request"))

    known = client.get("/api/intel/45.33.32.156")
    unknown = client.get("/api/intel/8.8.8.8")
    assert known.status_code == unknown.status_code == 200
    assert known.json()["malicious"] is None
    assert known.json()["source"] == "unavailable"
    assert unknown.json()["malicious"] is None
    assert unknown.json()["score"] is None
    assert "provenance" in unknown.json()
    assert len(client.get("/api/intel/all").json()) == 2


def test_intelligence_does_not_send_private_or_reserved_ips_to_providers(client, monkeypatch):
    monkeypatch.setattr(intel, "VT_KEY", "test-key")
    monkeypatch.setattr(intel, "ABUSE_KEY", "test-key")
    monkeypatch.setattr(intel, "_check_virustotal", lambda _ip: pytest.fail("unexpected VirusTotal request"))
    monkeypatch.setattr(intel, "_check_abuseipdb", lambda _ip: pytest.fail("unexpected AbuseIPDB request"))

    for ip in ("10.0.0.1", "192.0.2.99", "2001:db8::1", "fc00::1"):
        result = client.get(f"/api/intel/{ip}").json()
        assert result["source"] == "private/reserved"
        assert result["provenance"]["status"] == "private_or_reserved"
    assert client.get("/api/intel/all").json() == []


def test_intelligence_api_merges_mocked_provider_results(client, monkeypatch):
    monkeypatch.setattr(intel, "VT_KEY", "test-key")
    monkeypatch.setattr(intel, "ABUSE_KEY", "test-key")
    monkeypatch.setattr(intel, "_check_virustotal", lambda _ip: ({
        "provider": "virustotal", "malicious_votes": 4, "malicious": True,
        "score": 40, "country": "US",
    }, {"status": "ok"}))
    monkeypatch.setattr(intel, "_check_abuseipdb", lambda _ip: ({
        "provider": "abuseipdb", "score": 75, "malicious": True,
        "country": "US", "reports": 8, "isp": "Example ISP",
    }, {"status": "ok"}))

    result = client.get("/api/intel/8.8.4.4").json()

    assert result["malicious"] is True
    assert result["score"] == 75
    assert result["source"] == "virustotal+abuseipdb"
    assert result["reports"] == 8


def test_ai_analysis_falls_back_when_provider_fails(monkeypatch):
    monkeypatch.setenv("SECVANTA_AI_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr("ai_engine.providers.GeminiProvider.analyze",
                        lambda _self, _incident: (_ for _ in ()).throw(OSError("offline")))

    result = analyst.analyze_alert({
        "alert_type": "sql_injection", "source_ip": "192.0.2.80", "severity": "HIGH",
        "description": "SQLi test", "mitre_id": "T1190", "tactic": "Initial Access",
    })

    assert result["source"] == "rule_based"
    assert result["mitre_id"] == "T1190"
    assert result["tactic"] == "Initial Access"
    assert result["actions"]


def test_ai_analysis_accepts_mocked_provider_response(monkeypatch):
    monkeypatch.setenv("SECVANTA_AI_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.setattr("ai_engine.providers.GroqProvider.analyze", lambda _self, _incident: {
        "summary": "Mock AI analysis", "impact": "LOW", "attack_interpretation": "Review",
        "investigation_steps": ["Review"], "remediation_recommendations": [],
        "mitre_suggestions": [], "confidence": "MEDIUM", "provider": "groq", "label": "Groq",
    })

    result = analyst.analyze_alert({"alert_type": "port_scan", "source_ip": "192.0.2.81",
                                    "mitre_id": "T1046"})

    assert result["source"] == "groq"
    assert result["summary"] == "Mock AI analysis"
    assert result["mitre_id"] == "T1046"
