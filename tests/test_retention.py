import threading

import pytest
from fastapi.testclient import TestClient

import app as app_module
from app import app
from database import store

OLD = "2000-01-01 00:00:00"
RECENT = "2026-12-10 00:00:00"
NOW = "2026-12-11 12:00:00"


def _insert_batch(batch_id, created_at, status="completed"):
    with store._db() as connection:
        connection.execute(
            """INSERT INTO analysis_batches
               (id,source,name,created_at,status,lines_read,ingested,duplicates,ignored)
               VALUES(?,?,?,?,?,0,0,0,0)""",
            (batch_id, "manual", batch_id, created_at, status),
        )


def _insert_ingestion_event(path, created_at):
    with store._db() as connection:
        connection.execute(
            """INSERT INTO live_ingestion_events
               (path,kind,detail,created_at) VALUES(?,?,?,?)""",
            (path, "rotation", "test event", created_at),
        )


@pytest.mark.parametrize("configured_days", [None, "0"])
def test_retention_is_off_by_default_and_deletes_nothing(isolated_store, monkeypatch, configured_days):
    if configured_days is None:
        monkeypatch.delenv("SECVANTA_RETENTION_DAYS", raising=False)
    else:
        monkeypatch.setenv("SECVANTA_RETENTION_DAYS", configured_days)
    monkeypatch.delenv("SENTINEL_RETENTION_DAYS", raising=False)
    monkeypatch.setattr(store, "now_ts", lambda: NOW)
    active_batch = store.live_batch()
    _insert_batch("old-closed", OLD)
    _insert_ingestion_event("old.log", OLD)
    alert = store.add_alert("brute_force", "HIGH", "192.0.2.1", "old", "", "")
    with store._db() as connection:
        connection.execute("UPDATE alerts SET timestamp=?,resolved=1 WHERE id=?", (OLD, alert["id"]))

    before = store.get_retention_status()
    result = store.run_retention()

    assert result["total_deleted"] == 0
    assert store.get_analysis_batch("old-closed") is not None
    assert store.live_batch()["id"] == active_batch["id"]
    assert store.get_alert(alert["id"]) is not None
    assert len(store.get_live_ingestion_events()) == 1
    assert before["retention_days"] == 0


def test_retention_removes_only_expired_data_and_preserves_active_state(isolated_store, monkeypatch):
    monkeypatch.setenv("SECVANTA_RETENTION_DAYS", "30")
    monkeypatch.setattr(store, "now_ts", lambda: NOW)
    live_batch = store.live_batch()
    with store._db() as connection:
        connection.execute("UPDATE analysis_batches SET created_at=? WHERE id=?", (OLD, live_batch["id"]))
    _insert_batch("old-closed", OLD)
    _insert_batch("recent-closed", RECENT)
    _insert_ingestion_event("old.log", OLD)
    _insert_ingestion_event("recent.log", RECENT)

    old_resolved = store.add_alert("brute_force", "HIGH", "192.0.2.2", "old resolved", "", "")
    recent_resolved = store.add_alert("brute_force", "HIGH", "192.0.2.3", "recent resolved", "", "")
    open_incident_alert = store.add_alert("brute_force", "HIGH", "192.0.2.4", "open incident", "", "")
    with store._db() as connection:
        connection.executemany(
            "UPDATE alerts SET timestamp=?,resolved=1 WHERE id=?",
            [(OLD, old_resolved["id"]), (RECENT, recent_resolved["id"]),
             (OLD, open_incident_alert["id"])],
        )
    store.create_incident({
        "id": "INC-OPEN-RETENTION", "status": "Open", "title": "Open incident",
        "severity": "HIGH", "risk_score": 80, "created_at": OLD, "updated_at": OLD,
        "first_seen": OLD, "last_seen": OLD,
    }, alert_ids=[open_incident_alert["id"]])
    store.set_live_offset("auth.log", 11, 12, 13, 14, 15, "fingerprint")

    with store._db() as connection:
        connection.execute(
            "INSERT INTO ml_entities(source,source_ip,last_bucket) VALUES(?,?,?)",
            ("ssh_login", "192.0.2.5", 1_700_000_000),
        )
        connection.executemany(
            """INSERT INTO ml_baseline_buckets
               (source,source_ip,bucket_start,features_json) VALUES(?,?,?,?)""",
            [
                ("ssh_login", "192.0.2.5", 1_600_000_000 + index * 60, "{}")
                for index in range(21)
            ],
        )
        connection.execute(
            """INSERT INTO ml_entity_scores
               (source,source_ip,bucket_start,score) VALUES(?,?,?,?)""",
            ("ssh_login", "192.0.2.5", OLD, 1.0),
        )
        connection.execute(
            "INSERT INTO ml_rule_windows(source_ip,start,end) VALUES(?,?,?)",
            ("192.0.2.5", 1_600_000_000, 1_600_000_060),
        )

    result = store.run_retention()

    assert result["live_ingestion_events"] == 1
    assert result["resolved_alerts"] == 1
    assert result["analysis_batches"] == 1
    assert result["ml_entity_scores"] == 1
    assert result["ml_rule_windows"] == 1
    assert store.get_analysis_batch("old-closed") is None
    assert store.get_analysis_batch("recent-closed") is not None
    assert store.live_batch()["id"] == live_batch["id"]
    assert store.get_alert(old_resolved["id"]) is None
    assert store.get_alert(recent_resolved["id"]) is not None
    assert store.get_alert(open_incident_alert["id"]) is not None
    assert store.get_incident("INC-OPEN-RETENTION")["status"] == "Open"
    assert store.get_live_offset("auth.log")["head_hash"] == "fingerprint"
    assert len(store.get_live_ingestion_events()) == 1
    with store._db() as connection:
        assert connection.execute("SELECT COUNT(*) FROM ml_baseline_buckets").fetchone()[0] == 20
        assert connection.execute("SELECT COUNT(*) FROM ml_entity_scores").fetchone()[0] == 0


def test_retention_deletes_in_bounded_chunks(isolated_store, monkeypatch):
    monkeypatch.setenv("SECVANTA_RETENTION_DAYS", "30")
    monkeypatch.setattr(store, "now_ts", lambda: NOW)
    with store._db() as connection:
        connection.executemany(
            """INSERT INTO live_ingestion_events(path,kind,detail,created_at)
               VALUES(?,?,?,?)""",
            ((f"old-{index}.log", "rotation", "old", OLD) for index in range(1101)),
        )

    result = store.run_retention()

    assert result["live_ingestion_events"] == 1101
    assert result["chunks"] >= 3
    assert store.get_live_ingestion_events() == []


def test_lifespan_runs_retention_at_startup_and_stops_task(isolated_store, monkeypatch):
    calls = []
    started_periodic_run = threading.Event()

    def run_retention(days, *, stop_event=None):
        calls.append(days)
        if stop_event:
            started_periodic_run.set()
            stop_event.wait()
        return {"total_deleted": 0}

    monkeypatch.setenv("SECVANTA_RETENTION_DAYS", "14")
    monkeypatch.setattr(app_module, "RETENTION_INTERVAL_SECONDS", 0.01)
    monkeypatch.setattr(store, "run_retention", run_retention)
    with TestClient(app):
        task = app.state.retention_task
        assert calls[0] == 14
        assert task is not None
        assert not task.done()
        assert started_periodic_run.wait(timeout=2)
    assert task.done()
    assert calls == [14, 14]


def test_live_status_exposes_retention_and_database_metrics(client):
    response = client.get("/api/live/status")
    assert response.status_code == 200
    storage = response.json()["storage"]
    assert storage["retention_days"] == 0
    assert storage["last_run_at"] is None
    assert storage["database_size_bytes"] >= 0
    assert {"logs", "alerts", "incidents", "analysis_batches", "live_ingestion_events",
            "ml_baseline_buckets"} <= storage["row_counts"].keys()


def test_storage_size_includes_sqlite_wal_file(isolated_store, monkeypatch):
    sizes = {
        store.DB_PATH: 100,
        f"{store.DB_PATH}-wal": 50,
    }
    monkeypatch.setattr(store.os.path, "getsize", lambda path: sizes[path])

    assert store.get_retention_status()["database_size_bytes"] == 150
