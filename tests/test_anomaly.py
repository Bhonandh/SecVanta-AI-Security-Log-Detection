import builtins
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from ai_engine.anomaly import AnomalyCore, extract_features
from database import store


NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
IP = "192.0.2.10"


def event(when, *, ip=IP, source="apache_access", path="/health", status=200,
          username="-", size=123):
    raw = (f'{ip} - {username} [01/Jan/2026:12:00:00 +0000] '
           f'"GET {path} HTTP/1.1" {status} {size} "-" "test"')
    return {
        "timestamp": when.strftime("%Y-%m-%d %H:%M:%S"), "source_ip": ip,
        "event_type": source, "username": username,
        "status": "failed" if status >= 400 else "success",
        "status_code": status if source == "apache_access" else None,
        "path": path if source == "apache_access" else "", "raw_log": raw,
    }


def fallback(monkeypatch):
    original = builtins.__import__

    def missing(name, *args, **kwargs):
        if name == "sklearn.ensemble":
            raise ModuleNotFoundError("No module named 'sklearn'", name="sklearn")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", missing)


def core(**kwargs):
    return AnomalyCore(clock=lambda: NOW, **kwargs)


def close(core_instance, minute, events, **kwargs):
    marker = event(minute + timedelta(minutes=1, seconds=1), ip="192.0.2.200")
    return core_instance.process([*events, marker], **kwargs)


def test_extract_features_for_both_sources():
    time = NOW - timedelta(minutes=10)
    ssh = [
        event(time, source="ssh_login", username="alice", status=401),
        event(time, source="ssh_login", username="bob", status=200),
        event(time, source="ssh_login", username="-", status=401),
    ]
    features = extract_features(ssh)
    assert features["event_count"] == 3
    assert features["failed_ratio"] == pytest.approx(2 / 3)
    assert features["distinct_users"] == 2
    assert features["distinct_paths"] is None
    assert features["bytes"] is None
    assert features["hour"] == 11

    apache = [
        event(time, path="/known", status=200, username="alice", size=100),
        event(time, path="/new", status=404, username="-", size=250),
        event(time, path="/new", status=503, username="bob", size=50),
    ]
    features = extract_features(apache, known_paths=["/known"])
    assert features["distinct_users"] == 2
    assert features["distinct_paths"] == 2
    assert features["new_path"] == 1
    assert features["client_error_ratio"] == pytest.approx(1 / 3)
    assert features["server_error_ratio"] == pytest.approx(1 / 3)
    assert features["failed_ratio"] == pytest.approx(2 / 3)
    assert features["bytes"] == 400
    apache[0]["raw_log"] = "not a valid access log"
    assert extract_features(apache)["bytes"] is None


def test_only_strictly_closed_buckets_are_scored(isolated_store, monkeypatch):
    fallback(monkeypatch)
    detector = core()
    start = NOW - timedelta(minutes=10)
    assert detector.process([event(start)]) == []
    assert detector.process([event(start + timedelta(minutes=1))]) == []
    results = detector.process([event(start + timedelta(minutes=1, seconds=1))])
    assert [row["bucket_start"] for row in results] == [start.strftime("%Y-%m-%d %H:%M:%S")]
    assert results[0]["features"]["event_count"] == 1


def test_future_events_are_retained_without_advancing_watermark(isolated_store, monkeypatch):
    fallback(monkeypatch)
    now = [NOW]
    detector = AnomalyCore(clock=lambda: now[0])
    start = NOW - timedelta(minutes=2)
    detector.process([event(start)])
    future = NOW + timedelta(hours=1)
    assert detector.process([event(future)]) == []
    assert detector.status()["watermark"] == start.strftime("%Y-%m-%d %H:%M:%S")
    assert detector.status()["future_dated_events"] == 1
    with store._db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM ml_pending_events").fetchone()[0] == 2
    now[0] = future
    detector = AnomalyCore(clock=lambda: now[0])
    results = detector.process()
    assert [row["bucket_start"] for row in results] == [start.strftime("%Y-%m-%d %H:%M:%S")]
    assert detector.status()["future_dated_events"] == 1
    results = detector.process([event(future + timedelta(minutes=1, seconds=1), ip="192.0.2.201")])
    assert results[0]["bucket_start"] == future.strftime("%Y-%m-%d %H:%M:%S")


def test_five_minute_future_boundary(isolated_store, monkeypatch):
    fallback(monkeypatch)
    detector = core()
    detector.process([event(NOW + timedelta(minutes=5))])
    assert detector.status()["watermark"] == "2026-01-01 12:05:00"
    detector.process([event(NOW + timedelta(minutes=5, seconds=1))])
    assert detector.status()["watermark"] == "2026-01-01 12:05:00"
    assert detector.status()["future_dated_events"] == 1
    fractional = event(NOW)
    fractional["timestamp"] = "2026-01-01 12:05:00.001"
    detector.process([fractional])
    assert detector.status()["watermark"] == "2026-01-01 12:05:00"
    assert detector.status()["future_dated_events"] == 2


def test_warmup_spike_normal_and_explanations(isolated_store, monkeypatch):
    fallback(monkeypatch)
    detector = core(min_baseline=3)
    start = NOW - timedelta(minutes=10)
    for index in range(3):
        minute = start + timedelta(minutes=index)
        result = close(detector, minute, [event(minute)])[0]
        assert not result["warm"]
        assert not result["anomalous"]
    assert detector.status("apache_access", IP)["warmup_progress"] == 1
    minute = start + timedelta(minutes=3)
    normal = close(detector, minute, [event(minute)])[0]
    assert normal["warm"] and not normal["anomalous"]
    minute += timedelta(minutes=1)
    spike = close(detector, minute, [event(minute, path=f"/probe/{i}", status=404) for i in range(15)])[0]
    assert spike["anomalous"]
    assert spike["score"] >= 6
    assert spike["top_features"][0]["feature"] in {"event_count", "distinct_paths", "bytes"}
    assert all({"value", "baseline", "explanation"} <= set(item) for item in spike["top_features"])
    assert detector.status("apache_access", IP)["baseline_buckets"] == 4


def test_fallback_is_lazy_and_reports_model(isolated_store, monkeypatch):
    detector = core()
    assert not detector._model_checked
    fallback(monkeypatch)
    assert detector.status()["model"] == "mad_fallback"


def test_entity_and_history_caps(isolated_store, monkeypatch):
    fallback(monkeypatch)
    detector = core(min_baseline=1, max_entities=2, max_history=2, max_paths=2)
    start = NOW - timedelta(minutes=12)
    for index in range(4):
        minute = start + timedelta(minutes=index)
        close(detector, minute, [event(minute, path=f"/{index}")])
    with store._db() as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM ml_baseline_buckets WHERE source_ip=?", (IP,)
        ).fetchone()[0] == 2
        assert len(json.loads(conn.execute(
            "SELECT paths_json FROM ml_entities WHERE source_ip=?", (IP,)
        ).fetchone()[0])) == 2
    minute = start + timedelta(minutes=4)
    close(detector, minute, [event(minute, ip="192.0.2.11")])
    minute += timedelta(minutes=1)
    close(detector, minute, [event(minute, ip="192.0.2.12")])
    assert detector.status()["tracked_entities"] == 2
    with store._db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM ml_entities WHERE source_ip=?", (IP,)).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM ml_baseline_buckets WHERE source_ip=?", (IP,)).fetchone()[0] == 0


def test_rule_window_excludes_training_and_new_paths(isolated_store, monkeypatch):
    fallback(monkeypatch)
    detector = core(min_baseline=2)
    start = NOW - timedelta(minutes=10)
    window = {"source_ip": IP, "start": start, "end": start + timedelta(minutes=1)}
    row = close(detector, start, [event(start, path="/attack")], rule_windows=[window])[0]
    assert row["excluded_by_rule"]
    assert detector.status("apache_access", IP)["baseline_buckets"] == 0
    start += timedelta(minutes=1)
    row = close(detector, start, [event(start, path="/attack")])[0]
    assert row["features"]["new_path"] == 1
    assert detector.status("apache_access", IP)["baseline_buckets"] == 1
    with pytest.raises(ValueError, match="rule window arrived"):
        detector.process(rule_windows=[window])


def test_paths_evict_by_last_observation_and_survive_restart(isolated_store, monkeypatch):
    fallback(monkeypatch)
    detector = core(min_baseline=5, max_paths=2)
    minute = NOW - timedelta(minutes=5)
    observed = [
        event(minute + timedelta(seconds=1), path="/a"),
        event(minute + timedelta(seconds=2), path="/b"),
        event(minute + timedelta(seconds=3), path="/c"),
        event(minute + timedelta(seconds=4), path="/a"),
    ]
    close(detector, minute, observed)
    with store._db() as conn:
        paths = json.loads(conn.execute(
            "SELECT paths_json FROM ml_entities WHERE source_ip=?", (IP,)
        ).fetchone()[0])
    assert paths == ["/c", "/a"]
    minute += timedelta(minutes=1)
    row = close(core(min_baseline=5, max_paths=2), minute, [event(minute, path="/a")])[0]
    assert row["features"]["new_path"] == 0


def test_determinism_and_restart_persistence(isolated_store, monkeypatch):
    fallback(monkeypatch)
    detector = core(min_baseline=3)
    detector.seed_baseline(IP)
    before = detector.status("apache_access", IP)
    restarted = core(min_baseline=3)
    assert restarted.status("apache_access", IP) == before
    minute = NOW - timedelta(minutes=1)
    events = [event(minute, path=f"/probe/{i}", status=404) for i in range(10)]
    with store.atomic():
        history = [json.loads(row["features_json"]) for row in store._transaction.get().execute(
            "SELECT features_json FROM ml_baseline_buckets WHERE source_ip=? ORDER BY bucket_start", (IP,)
        )]
        features = extract_features(events, ["/health"])
        assert detector._score(history, features) == restarted._score(history, features)
    row = close(restarted, minute, events)[0]
    assert row["anomalous"]
    assert row["features"]["new_path"] == 1
    assert core(min_baseline=3).status("apache_access", IP)["baseline_buckets"] == 3


def test_real_bucket_replaces_overlapping_synthetic_bucket(isolated_store, monkeypatch):
    fallback(monkeypatch)
    detector = core(min_baseline=2)
    detector.seed_baseline(IP)
    minute = NOW - timedelta(minutes=2)
    row = close(detector, minute, [event(minute)])[0]
    assert row["baseline_buckets"] == 1
    with store._db() as conn:
        assert conn.execute(
            "SELECT synthetic FROM ml_baseline_buckets WHERE source_ip=? AND bucket_start=?",
            (IP, int(minute.timestamp())),
        ).fetchone()[0] == 0


def test_additive_schema_preserves_existing_logs(isolated_store):
    with sqlite3.connect(store.DB_PATH) as conn:
        conn.execute("""CREATE TABLE logs (
            id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, source_ip TEXT NOT NULL,
            event_type TEXT NOT NULL, username TEXT NOT NULL, status TEXT NOT NULL,
            raw_log TEXT NOT NULL DEFAULT '', hostname TEXT NOT NULL DEFAULT '',
            auth_method TEXT NOT NULL DEFAULT '', event_action TEXT NOT NULL DEFAULT '',
            method TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '',
            status_code INTEGER, user_agent TEXT NOT NULL DEFAULT ''
        )""")
        conn.execute(
            """INSERT INTO logs(timestamp,source_ip,event_type,username,status)
               VALUES('2026-01-01 12:00:00',?,'ssh_login','alice','success')""", (IP,)
        )
    detector = core(min_baseline=1)
    detector.seed_baseline(IP, source="ssh_login")
    original = store.get_logs()[0]
    assert (original["source_ip"], original["username"], original["status"]) == (IP, "alice", "success")
    with store._db() as conn:
        tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"ml_state", "ml_entities", "ml_baseline_buckets", "ml_pending_events", "ml_rule_windows"} <= tables


def test_late_events_rejected_without_partial_ingest(isolated_store, monkeypatch):
    fallback(monkeypatch)
    detector = core()
    minute = NOW - timedelta(minutes=10)
    close(detector, minute, [event(minute)])
    with pytest.raises(ValueError, match="after its bucket closed"):
        detector.process([event(minute), event(minute + timedelta(minutes=2))])
    with store._db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM ml_pending_events").fetchone()[0] == 1


def test_real_isolation_forest_when_installed(isolated_store):
    pytest.importorskip("sklearn.ensemble")
    detector = core(min_baseline=3)
    detector.seed_baseline(IP)
    assert detector.status()["model"] == "isolation_forest"
    minute = NOW - timedelta(minutes=1)
    with store._db() as conn:
        history = [json.loads(row["features_json"]) for row in conn.execute(
            "SELECT features_json FROM ml_baseline_buckets WHERE source_ip=? ORDER BY bucket_start", (IP,)
        )]
    features = extract_features([event(minute)], ["/health"])
    assert detector._score(history, features) == core(min_baseline=3)._score(history, features)
    normal = close(detector, minute, [event(minute)])[0]
    assert not normal["anomalous"]
    minute += timedelta(minutes=1)
    result = close(detector, minute, [event(minute, path=f"/x{i}", status=404) for i in range(12)])[0]
    assert result["anomalous"]
    assert isinstance(result["model_score"], float)


def test_forest_decision_contributes_to_score(isolated_store):
    class Forest:
        def __init__(self, **kwargs):
            pass

        def fit(self, vectors):
            return self

        def decision_function(self, vectors):
            return [-0.2]

    detector = core(min_baseline=2)
    detector._model_checked = True
    detector._forest_class = Forest
    detector.seed_baseline(IP)
    minute = NOW - timedelta(minutes=1)
    result = close(detector, minute, [event(minute, size=31) for _ in range(4)])[0]
    assert result["model_score"] == 0.2
    assert result["score"] == pytest.approx(6.2)
    assert result["anomalous"]
