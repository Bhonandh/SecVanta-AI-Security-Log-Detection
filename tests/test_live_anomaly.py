import json
import logging
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

import pytest

import app as app_module
import live.anomaly as live_ml
from ai_engine.anomaly import AnomalyCore
from database import store
from incidents.service import _entities, _risk, correlate_alerts
from live.tailer import LogTailer


NOW = datetime(2026, 1, 2, 12, 0, tzinfo=timezone.utc)
IP = "192.0.2.41"


@pytest.fixture
def detector(isolated_store, monkeypatch):
    core = AnomalyCore(clock=lambda: NOW, min_baseline=3)
    monkeypatch.setattr(core, "_model", lambda: None)
    monkeypatch.setattr(live_ml, "_core", core)
    return core


def apache(when, ip, path, status=200):
    stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 123 "-" "test"'


def ssh(when, ip, index):
    return (f"{when.strftime('%Y-%m-%dT%H:%M:%SZ')} host sshd[{index}]: "
            f"Failed password for admin from {ip} port {40000 + index} ssh2")


def write_spike(path):
    when = NOW - timedelta(minutes=1)
    lines = [apache(when, IP, f"/probe/{index}") for index in range(15)]
    lines.append(apache(NOW + timedelta(seconds=1), "192.0.2.42", "/health"))
    path.write_text("\n".join(lines) + "\n")


def monitor(root, filename, source):
    return LogTailer([{"path": filename, "source": source}], root=str(root))


def ml_result(ip, when, source="apache_access"):
    return {
        "source": source, "source_ip": ip, "bucket_start": when.strftime("%Y-%m-%d %H:%M:%S"),
        "bucket_end": (when + timedelta(minutes=1)).strftime("%Y-%m-%d %H:%M:%S"),
        "usernames": [], "score": 8.0, "model_score": None, "anomalous": True,
        "top_features": [{"feature": "distinct_paths", "value": 8, "baseline": 1,
                          "explanation": "distinct paths 8x above this entity's baseline"}],
    }


def publish(batch_id, result):
    with store.atomic():
        live_ml._publish(batch_id, result)


def test_live_anomaly_alerts_and_apis(client, detector, tmp_path, monkeypatch):
    detector.seed_baseline(IP)
    path = tmp_path / "access.log"
    write_spike(path)
    tailer = monitor(tmp_path, path.name, "apache")
    tailer.poll_once()
    tailer.close()

    alerts = client.get("/api/alerts").json()
    assert len(alerts) == 1
    alert = alerts[0]
    assert (alert["alert_type"], alert["detection_source"], alert["severity"]) == (
        "ml_anomaly", "ml", "MEDIUM"
    )
    assert (alert["mitre_id"], alert["mitre_technique"], alert["tactic"]) == ("", "", "")
    evidence = alert["evidence"][0]
    assert evidence["score"] >= 6
    assert evidence["top_features"] and {"value", "baseline"} <= evidence["top_features"][0].keys()
    feed = client.get("/api/live/feed").json()["items"]
    assert feed[0]["alert"]["detection_source"] == "ml"
    assert feed[0]["incident"]["risk_score"] == 40
    detail = client.get(f"/api/analysis/{store.live_batch()['id']}").json()
    assert detail["alerts"][0]["id"] == alert["id"]
    exported = client.get(f"/api/analysis/{store.live_batch()['id']}/export/csv")
    assert exported.status_code == 200
    assert "detection_source" in exported.text and "distinct_paths" in exported.text
    captured = []
    original = app_module.Preformatted

    def capture(text, *args, **kwargs):
        captured.append(text)
        return original(text, *args, **kwargs)

    monkeypatch.setattr(app_module, "Preformatted", capture)
    pdf = client.get(f"/api/analysis/{store.live_batch()['id']}/export/pdf")
    assert pdf.status_code == 200
    assert any("top_features" in value and "baseline" in value for value in captured)


def test_rule_and_ml_alerts_correlate_in_live_batch(client, detector, tmp_path):
    detector.seed_baseline(IP)
    minute = NOW - timedelta(minutes=1)
    path = tmp_path / "access.log"
    records = [apache(minute, IP, f"/missing/{index}", status=404) for index in range(15)]
    records.append(apache(NOW + timedelta(seconds=1), "192.0.2.42", "/health"))
    path.write_text("\n".join(records) + "\n")
    tailer = monitor(tmp_path, path.name, "apache")
    tailer.poll_once()
    tailer.close()
    alerts = client.get("/api/alerts").json()
    assert {item["detection_source"] for item in alerts} == {"rule", "ml"}
    assert {item["incident_id"] for item in alerts} == {alerts[0]["incident_id"]}
    incident = store.get_incident(alerts[0]["incident_id"])
    assert incident["risk_score"] == 55
    assert incident["risk_factors"]["ml_rule_overlap_bonus"] == 10
    assert incident["mitre"] == [["T1595.003", "Wordlist Scanning", "Reconnaissance"]]


def test_live_pipeline_with_real_isolation_forest(isolated_store, monkeypatch, tmp_path):
    pytest.importorskip("sklearn.ensemble")
    core = AnomalyCore(clock=lambda: NOW, min_baseline=3)
    monkeypatch.setattr(live_ml, "_core", core)
    core.seed_baseline(IP)
    path = tmp_path / "access.log"
    write_spike(path)
    tailer = monitor(tmp_path, path.name, "apache")
    tailer.poll_once()
    tailer.close()
    assert isinstance(store.get_alerts()[0]["evidence"][0]["model_score"], float)


@pytest.mark.parametrize("ml_first", [False, True])
def test_bonus_is_pairwise_and_order_independent(isolated_store, ml_first):
    stamp = NOW.strftime("%Y-%m-%d %H:%M:%S")
    rule = store.add_alert("brute_force", "HIGH", IP, "rule", "T1110", "Brute Force",
                           tactic="Credential Access", event_timestamp=stamp)
    ml = store.add_alert("ml_anomaly", "MEDIUM", IP, "anomaly", "", "",
                         event_timestamp=stamp, detection_source="ml")
    first, second = (ml, rule) if ml_first else (rule, ml)
    incident = correlate_alerts([first])[0]
    incident = correlate_alerts([second])[0]
    assert incident["risk_score"] == 75
    assert incident["risk_factors"]["ml_rule_overlap_bonus"] == 10
    assert "ML/rule overlap bonus" in incident["risk_factors"]["formula"]
    assert incident["mitre"] == [["T1110", "Brute Force", "Credential Access"]]
    score, factors = _risk([rule], _entities([rule]))
    assert score == 60 and "ml_rule_overlap_bonus" not in factors


def test_bonus_requires_shared_ip_or_user_and_window(isolated_store):
    rule = {"alert_type": "rule", "severity": "HIGH", "source_ip": IP,
            "event_timestamp": "2026-01-02 12:00:00", "affected_paths": ["/common"]}
    ml = {"alert_type": "ml_anomaly", "detection_source": "ml", "severity": "MEDIUM",
          "source_ip": "192.0.2.99", "event_timestamp": "2026-01-02 12:01:00",
          "affected_paths": ["/common"]}
    assert _risk([rule, ml], _entities([rule, ml]), 5)[1]["ml_rule_overlap_bonus"] == 0
    ml["source_ip"] = IP
    ml["event_timestamp"] = "2026-01-02 12:06:00"
    assert _risk([rule, ml], _entities([rule, ml]), 5)[1]["ml_rule_overlap_bonus"] == 0
    ml["source_ip"] = "192.0.2.99"
    ml["event_timestamp"] = "2026-01-02 12:01:00"
    rule["affected_users"] = ml["affected_users"] = ["alice"]
    assert _risk([rule, ml], _entities([rule, ml]), 5)[1]["ml_rule_overlap_bonus"] == 10


def test_bonus_applies_once_and_score_is_capped(isolated_store):
    rule = {"alert_type": "critical_rule", "severity": "CRITICAL", "source_ip": IP,
            "event_timestamp": "2026-01-02 12:00:00", "tactic": "Impact"}
    ml = {"alert_type": "ml_anomaly", "detection_source": "ml", "severity": "MEDIUM",
          "source_ip": IP, "event_timestamp": "2026-01-02 12:01:00"}
    another_rule = {**rule, "alert_type": "another_rule", "tactic": "Discovery"}
    score, factors = _risk([rule, another_rule, ml], _entities([rule, another_rule, ml]))
    assert score == 100
    assert factors["ml_rule_overlap_bonus"] == 10


def test_ml_alert_invariants_enforced(isolated_store):
    for severity, mitre, tactic in [("HIGH", "", ""), ("MEDIUM", "T1110", ""), ("MEDIUM", "", "Discovery")]:
        with pytest.raises(ValueError):
            store.add_alert("ml_anomaly", severity, IP, "bad", mitre, "", tactic=tactic,
                            detection_source="ml")
    with pytest.raises(ValueError):
        store.add_alert("ml_anomaly", "MEDIUM", IP, "bad", "", "", detection_source="other")


def test_cooldown_dedup_and_restart(isolated_store, detector):
    batch = store.live_batch()["id"]
    publish(batch, ml_result(IP, NOW))
    alert = store.get_alerts()[0]
    store.resolve_alert(alert["id"])
    publish(batch, ml_result(IP, NOW))
    publish(batch, ml_result(IP, NOW + timedelta(minutes=4), source="ssh_login"))
    assert len(store.get_alerts(resolved=True)) == 1
    assert store.get_alerts() == []
    publish(batch, ml_result(IP, NOW + timedelta(minutes=6)))
    publish(batch, ml_result("192.0.2.42", NOW))
    assert len(store.get_alerts()) == 2
    assert store.get_alerts(resolved=True)[0]["detection_source"] == "ml"


def test_no_model_work_under_ingestion_lock(detector, monkeypatch, tmp_path):
    detector.seed_baseline(IP)
    original = detector._score
    probed = []

    def score(*args):
        acquired = []
        db_available = []

        def probe():
            success = app_module._ingest_lock.acquire(blocking=False)
            acquired.append(success)
            if success:
                app_module._ingest_lock.release()
            with sqlite3.connect(store.DB_PATH, timeout=1) as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.rollback()
                db_available.append(True)

        worker = threading.Thread(target=probe)
        worker.start()
        worker.join(timeout=3)
        assert not worker.is_alive()
        assert acquired == [True]
        assert db_available == [True]
        probed.append(True)
        return original(*args)

    monkeypatch.setattr(detector, "_score", score)
    path = tmp_path / "access.log"
    write_spike(path)
    tailer = monitor(tmp_path, path.name, "apache")
    tailer.poll_once()
    tailer.close()
    assert probed and store.get_alerts()[0]["alert_type"] == "ml_anomaly"


def test_restart_recovers_staged_buckets_after_publication_failure(detector, monkeypatch, tmp_path):
    detector.seed_baseline(IP)
    path = tmp_path / "access.log"
    write_spike(path)
    original = live_ml._publish

    def fail(_batch, result):
        if result["anomalous"]:
            raise RuntimeError("publication failed")

    monkeypatch.setattr(live_ml, "_publish", fail)
    tailer = monitor(tmp_path, path.name, "apache")
    with pytest.raises(RuntimeError, match="publication failed"):
        tailer.poll_once()
    tailer.close()
    assert store.get_live_offset(str(path))["offset"] == path.stat().st_size
    assert store.next_live_ml_job() is None
    assert store.has_pending_ml_events()
    assert store.get_alerts() == []
    monkeypatch.setattr(live_ml, "_publish", original)
    replacement = AnomalyCore(clock=lambda: NOW, min_baseline=3)
    monkeypatch.setattr(replacement, "_model", lambda: None)
    monkeypatch.setattr(live_ml, "_core", replacement)
    restarted = monitor(tmp_path, path.name, "apache")
    restarted.poll_once()
    restarted.poll_once()
    restarted.close()
    assert len(store.get_alerts()) == 1
    assert store.get_alerts()[0]["detection_source"] == "ml"


def test_restart_recovers_job_after_checkpoint(detector, monkeypatch, tmp_path):
    detector.seed_baseline(IP)
    path = tmp_path / "access.log"
    write_spike(path)
    original = app_module.drain_live_anomalies

    def fail():
        raise RuntimeError("interrupted after checkpoint")

    monkeypatch.setattr(app_module, "drain_live_anomalies", fail)
    tailer = monitor(tmp_path, path.name, "apache")
    with pytest.raises(RuntimeError, match="interrupted"):
        tailer.poll_once()
    tailer.close()
    assert store.next_live_ml_job() is not None
    monkeypatch.setattr(app_module, "drain_live_anomalies", original)
    restarted = monitor(tmp_path, path.name, "apache")
    restarted.poll_once()
    restarted.close()
    assert store.next_live_ml_job() is None
    assert len(store.get_alerts()) == 1


def test_late_event_is_logged_and_ingested(detector, tmp_path):
    path = tmp_path / "access.log"
    minute = NOW - timedelta(minutes=3)
    path.write_text(apache(minute, IP, "/a") + "\n" +
                    apache(minute + timedelta(minutes=1, seconds=1), "192.0.2.42", "/b") + "\n")
    tailer = monitor(tmp_path, path.name, "apache")
    tailer.poll_once()
    with path.open("a") as out:
        out.write(apache(minute + timedelta(seconds=2), IP, "/late") + "\n")
    tailer.poll_once()
    tailer.close()
    assert any(log["path"] == "/late" for log in store.get_logs())
    notice = store.get_live_ingestion_events()[-1]
    assert notice["kind"] == "ml_late_event"
    assert "not scored" in notice["detail"]


def test_live_future_event_does_not_advance_watermark(detector, tmp_path):
    path = tmp_path / "access.log"
    past = NOW - timedelta(minutes=2)
    future = NOW + timedelta(hours=1)
    path.write_text(apache(past, IP, "/a") + "\n" + apache(future, IP, "/future") + "\n")
    tailer = monitor(tmp_path, path.name, "apache")
    tailer.poll_once()
    tailer.close()
    assert detector.status()["watermark"] == past.strftime("%Y-%m-%d %H:%M:%S")
    assert detector.status()["future_dated_events"] == 1
    assert len(store.get_logs()) == 2
    assert detector.status("apache_access", IP)["baseline_buckets"] == 0


def test_later_rule_retracts_closed_baseline(detector, tmp_path):
    minute = NOW - timedelta(minutes=3)
    path = tmp_path / "auth.log"
    path.write_text("\n".join([
        ssh(minute + timedelta(seconds=1), IP, 1),
        ssh(minute + timedelta(seconds=2), IP, 2),
        ssh(minute + timedelta(minutes=1, seconds=1), "192.0.2.42", 3),
    ]) + "\n")
    tailer = monitor(tmp_path, path.name, "ssh")
    tailer.poll_once()
    assert detector.status("ssh_login", IP)["baseline_buckets"] == 1
    with path.open("a") as out:
        for index in range(4, 7):
            out.write(ssh(minute + timedelta(minutes=1, seconds=index), IP, index) + "\n")
    tailer.poll_once()
    tailer.close()
    assert any(alert["alert_type"] == "brute_force" for alert in store.get_alerts())
    brute = next(alert for alert in store.get_alerts() if alert["alert_type"] == "brute_force")
    assert (brute["severity"], brute["mitre_id"], len(brute["evidence"])) == ("HIGH", "T1110", 5)
    assert detector.status("ssh_login", IP)["baseline_buckets"] == 0
    assert all(alert["detection_source"] == "rule" for alert in store.get_alerts())


def test_late_rule_retracts_paths_from_baseline(detector, tmp_path):
    minute = NOW - timedelta(minutes=3)
    path = tmp_path / "access.log"
    records = [apache(minute + timedelta(seconds=55 + index), IP, f"/early/{index}", status=404)
               for index in range(5)]
    records.append(apache(minute + timedelta(minutes=1, seconds=1), "192.0.2.42", "/health"))
    path.write_text("\n".join(records) + "\n")
    tailer = monitor(tmp_path, path.name, "apache")
    tailer.poll_once()
    with store._db() as conn:
        before = json.loads(conn.execute(
            "SELECT paths_json FROM ml_entities WHERE source_ip=?", (IP,)
        ).fetchone()[0])
    assert len(before) == 5
    with path.open("a") as out:
        for index in range(5):
            out.write(apache(minute + timedelta(minutes=1, seconds=5 + index), IP,
                             f"/later/{index}", status=404) + "\n")
    tailer.poll_once()
    tailer.close()
    assert any(alert["alert_type"] == "apache_404_burst" for alert in store.get_alerts())
    with store._db() as conn:
        after = json.loads(conn.execute(
            "SELECT paths_json FROM ml_entities WHERE source_ip=?", (IP,)
        ).fetchone()[0])
    assert after == []
    assert detector.status("apache_access", IP)["baseline_buckets"] == 0


@pytest.mark.parametrize("environment,argv", [("2", []), ("", ["--workers", "2"]), ("", ["--workers=3"])])
def test_multiple_worker_warning(isolated_store, monkeypatch, caplog, environment, argv):
    monkeypatch.setenv("WEB_CONCURRENCY", environment)
    monkeypatch.setattr(app_module.sys, "argv", ["uvicorn", *argv])
    with caplog.at_level(logging.WARNING):
        app_module._warn_multiple_workers()
    assert "require exactly one worker" in caplog.text


def test_single_worker_does_not_warn(isolated_store, monkeypatch, caplog):
    monkeypatch.setenv("WEB_CONCURRENCY", "1")
    monkeypatch.setattr(app_module.sys, "argv", ["uvicorn", "--workers", "1"])
    with caplog.at_level(logging.WARNING):
        app_module._warn_multiple_workers()
    assert "require exactly one worker" not in caplog.text


def test_alert_source_additive_migration(isolated_store):
    with sqlite3.connect(store.DB_PATH) as conn:
        conn.execute("""CREATE TABLE alerts (
            id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, alert_type TEXT NOT NULL,
            severity TEXT NOT NULL, source_ip TEXT NOT NULL, description TEXT NOT NULL,
            mitre_id TEXT NOT NULL DEFAULT '', mitre_technique TEXT NOT NULL DEFAULT '',
            tactic TEXT NOT NULL DEFAULT '', resolved INTEGER NOT NULL DEFAULT 0,
            evidence_json TEXT NOT NULL DEFAULT '[]', affected_ips_json TEXT NOT NULL DEFAULT '[]',
            affected_users_json TEXT NOT NULL DEFAULT '[]', affected_paths_json TEXT NOT NULL DEFAULT '[]',
            confidence TEXT NOT NULL DEFAULT 'MEDIUM', remediation_json TEXT NOT NULL DEFAULT '[]',
            fingerprint TEXT NOT NULL DEFAULT ''
        )""")
        conn.execute("""INSERT INTO alerts(timestamp,alert_type,severity,source_ip,description,mitre_id)
                        VALUES('2026-01-02 12:00:00','brute_force','HIGH',?,'original','T1110')""", (IP,))
    alert = store.get_alert(1)
    assert (alert["description"], alert["mitre_id"], alert["detection_source"]) == ("original", "T1110", "rule")
    with sqlite3.connect(store.DB_PATH) as conn:
        assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1
