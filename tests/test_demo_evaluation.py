import os
import random
import subprocess
import sys
import urllib.request
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import app as app_module
import detections.engine as engine
import live.anomaly as live_ml
from ai_engine.anomaly import AnomalyCore, extract_features
from collectors.mixed import parse_mixed_log_text
from config import settings
from database import store
from intelligence import intel
from live.tailer import LogTailer
from tools import simulate_logs as simulator
from tools.evaluate_demo import evaluate_scenario


START = datetime(2026, 1, 2, 12, 0, 10, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def forbid_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network request")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(intel, "VT_KEY", "")
    monkeypatch.setattr(intel, "ABUSE_KEY", "")
    monkeypatch.delenv("SECVANTA_PROMPT_INJECTION_PATTERNS", raising=False)


def parse_lines(lines):
    events, errors, _, _, _, _ = parse_mixed_log_text("\n".join(lines))
    assert not errors and len(events) == len(lines)
    return events


@pytest.mark.parametrize("model", ["fallback", "forest"])
def test_low_and_slow_is_rule_silent_and_publishes_explained_ml(isolated_store, tmp_path, monkeypatch, model):
    if model == "forest":
        pytest.importorskip("sklearn.ensemble")
    configured = replace(settings, apache_request_threshold=2, apache_activity_window=2,
                         apache_sensitive_path_threshold=1, apache_404_threshold=1,
                         apache_suspicious_method_threshold=1, apache_error_threshold=1)
    monkeypatch.setattr(simulator, "settings", configured)
    monkeypatch.setattr(engine, "settings", configured)
    monkeypatch.setattr(app_module, "settings", configured)
    clock = [START]
    core = AnomalyCore(clock=lambda: clock[0])
    if model == "fallback":
        monkeypatch.setattr(core, "_model", lambda: None)
    monkeypatch.setattr(live_ml, "_core", core)
    core.seed_baseline("192.0.2.100", source="apache_access")
    assert core.status("apache_access", "192.0.2.100")["warmup_progress"] == 1
    interval = simulator.low_and_slow_interval()
    rng = random.Random(42)
    stamps = [START + timedelta(seconds=index * interval) for index in range(3)]
    lines = [simulator.make_line("low_and_slow", index, rng, stamp) for index, stamp in enumerate(stamps)]
    events = parse_lines(lines)
    assert interval > configured.apache_activity_window * 60
    assert all(event["status_code"] == 200 and event["method"] == "GET" for event in events)
    marker_time = stamps[-1].replace(second=0) + timedelta(minutes=1, seconds=1)
    marker = simulator.make_line("normal", 999, rng, marker_time)
    marker_event = parse_lines([marker])[0]
    core.seed_baseline(marker_event["source_ip"], source=marker_event["event_type"])
    (tmp_path / "events.log").write_text("\n".join([*lines, marker]) + "\n")
    clock[0] = marker_time
    tailer = LogTailer([{"path": "events.log", "source": "auto"}], root=str(tmp_path))
    try:
        tailer.poll_once()
    finally:
        tailer.close()
    alerts = store.get_alerts(limit=1000)
    assert not [alert for alert in alerts if alert["detection_source"] == "rule"]
    alert = next(alert for alert in alerts if alert["detection_source"] == "ml")
    assert alert["alert_type"] == "ml_anomaly"
    assert (alert["mitre_id"], alert["mitre_technique"], alert["tactic"]) == ("", "", "")
    features = alert["evidence"][0]["top_features"]
    assert any(feature["feature"] == "bytes" and feature["value"] == 2048 and feature["baseline"] == 123
               for feature in features)
    assert any(item["alert"]["id"] == alert["id"] for item in store.get_live_feed())
    assert any(item["id"] == alert["id"] for item in store.get_live_anomalies())
    assert alert["id"] in [item["id"] for item in store.get_incident(alert["incident_id"])["alerts"]]


@pytest.mark.parametrize("start", [
    datetime(2026, 1, 2, 12, 0, 10, tzinfo=timezone.utc),
    datetime(2026, 1, 2, 23, 59, 10, tzinfo=timezone.utc),
    datetime(2026, 1, 3, 0, 1, 10, tzinfo=timezone.utc),
])
@pytest.mark.parametrize("model", ["fallback", "forest"])
def test_seeded_normal_is_alert_free_over_two_minutes(isolated_store, tmp_path, monkeypatch, start, model):
    if model == "forest":
        pytest.importorskip("sklearn.ensemble")
    clock = [start]
    core = AnomalyCore(clock=lambda: clock[0])
    if model == "fallback":
        monkeypatch.setattr(core, "_model", lambda: None)
    monkeypatch.setattr(live_ml, "_core", core)
    rng = random.Random(42)
    stamps = [start + timedelta(minutes=index) for index in range(4)]
    lines = [simulator.make_line("normal", index, rng, stamp) for index, stamp in enumerate(stamps)]
    events = parse_lines(lines)
    for event in events:
        core.seed_baseline(event["source_ip"], source=event["event_type"])
        assert core.status(event["event_type"], event["source_ip"])["warmup_progress"] == 1
    (tmp_path / "normal.log").write_text("\n".join(lines) + "\n")
    clock[0] = stamps[-1]
    tailer = LogTailer([{"path": "normal.log", "source": "auto"}], root=str(tmp_path))
    try:
        tailer.poll_once()
    finally:
        tailer.close()
    assert store.get_alerts() == []
    with store._db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM ml_entity_scores WHERE score IS NOT NULL").fetchone()[0] == 3
    assert core.status()["future_dated_events"] == 0


def test_low_and_slow_rejects_impossible_configurations(monkeypatch):
    monkeypatch.setattr(simulator, "settings", replace(settings, apache_request_threshold=1))
    with pytest.raises(ValueError, match="threshold of at least 2"):
        simulator.low_and_slow_interval()
    monkeypatch.setattr(simulator, "settings", settings)
    monkeypatch.setenv("SECVANTA_PROMPT_INJECTION_PATTERNS", '["catalog"]')
    with pytest.raises(ValueError, match="prompt-injection patterns"):
        simulator.make_line("low_and_slow", 0, random.Random(42), START)


def test_circular_hour_baseline_still_flags_a_large_time_shift(monkeypatch):
    core = AnomalyCore()
    monkeypatch.setattr(core, "_model", lambda: None)
    template = {"source_ip": "192.0.2.1", "event_type": "ssh_login", "username": "demo", "status": "success"}
    history = [extract_features([{**template, "timestamp": f"2026-01-02 {hour:02}:00:00"}])
               for hour in [23] * 10 + [0] * 10]
    current = extract_features([{**template, "timestamp": "2026-01-02 12:00:00"}])
    score, anomalous, features, _ = core._score(history, current)
    assert anomalous and score >= 6
    assert features[0]["feature"] == "hour"


def test_low_and_slow_cli_enforces_configured_pacing(tmp_path, monkeypatch):
    configured = replace(settings, apache_request_threshold=2, apache_activity_window=2)
    monkeypatch.setattr(simulator, "settings", configured)
    monkeypatch.setenv("SECVANTA_LIVE_LOG_DIR", str(tmp_path))
    waits = []
    monkeypatch.setattr(simulator.time, "sleep", waits.append)
    simulator.main(["--scenario", "low_and_slow", "--count", "2", "--rate", "100", "--file", "slow.log"])
    assert waits == [121]
    assert len(parse_lines((tmp_path / "slow.log").read_text().splitlines())) == 2


def test_evaluator_disables_network_and_restores_store(isolated_store, tmp_path, monkeypatch):
    monkeypatch.setattr(AnomalyCore, "_model", lambda self: None)
    monkeypatch.setattr(intel, "VT_KEY", "configured")
    monkeypatch.setattr(intel, "ABUSE_KEY", "configured")
    original_db = store.DB_PATH
    result = evaluate_scenario("low_and_slow", tmp_path / "evaluation")
    assert result["rules"] is False and result["ml"] is True and result["time_seconds"] == 61
    assert store.DB_PATH == original_db
    assert (intel.VT_KEY, intel.ABUSE_KEY) == ("configured", "configured")


def test_evaluator_cli_reports_all_scenarios_without_touching_configured_store(tmp_path):
    protected = tmp_path / "do-not-touch.sqlite3"
    protected.write_text("unchanged")
    env = {**os.environ, "SECVANTA_SQLITE_FILE": str(protected), "SENTINEL_SQLITE_FILE": str(protected), "GEMINI_API_KEY": "",
           "GROQ_API_KEY": "", "VIRUSTOTAL_API_KEY": "", "ABUSEIPDB_API_KEY": ""}
    env.pop("SECVANTA_PROMPT_INJECTION_PATTERNS", None)
    result = subprocess.run([sys.executable, str(ROOT / "tools/evaluate_demo.py")],
                            env=env, text=True, capture_output=True, timeout=120, check=True)
    assert "Synthetic evaluation only; no accuracy claims." in result.stdout
    assert "Time to detect" in result.stdout and "Normal false ML" in result.stdout
    lines = result.stdout.splitlines()
    assert [line.split()[0] for line in lines[2:]] == list(simulator.SCENARIOS)
    assert lines[2].split() == ["normal", "N", "N", "-", "0"]
    assert next(line for line in lines if line.startswith("low_and_slow")).split()[1:4] == ["N", "Y", "61s"]
    assert protected.read_text() == "unchanged"
