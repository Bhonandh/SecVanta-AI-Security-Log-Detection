from datetime import datetime, timezone
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

from config import settings
from database import store
from live.tailer import LogTailer
from tools.simulate_logs import make_line


SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "simulate_logs.py"


@pytest.mark.parametrize(("scenario", "count", "expected"), [
    ("normal", 10, None),
    ("ssh_bruteforce", settings.ssh_brute_force_threshold, "brute_force"),
    ("web_scan", settings.apache_404_threshold, "apache_404_burst"),
    ("sqli_probe", 1, "apache_sql_injection"),
    ("password_spray", settings.ssh_password_spray_threshold, "ssh_password_spraying"),
])
def test_simulator_tailer_detection(isolated_store, tmp_path, scenario, count, expected):
    env = {**os.environ, "SECVANTA_LIVE_LOG_DIR": str(tmp_path)}
    subprocess.run(
        [sys.executable, str(SCRIPT), "--file", "events.log", "--scenario", scenario,
         "--seed", "42", "--rate", "100000", "--count", str(count)],
        check=True, env=env, capture_output=True, text=True, timeout=20,
    )
    monitor = LogTailer([{"path": "events.log", "source": "auto"}], root=str(tmp_path))
    try:
        while monitor.poll_once()[0]["lines_read"]:
            pass
    finally:
        monitor.close()
    alerts = store.get_alerts(limit=1000)
    if expected is None:
        assert alerts == []
    else:
        assert any(alert["alert_type"] == expected for alert in alerts)
        assert store.get_incidents()


def test_seeded_generation_is_deterministic_for_fixed_time():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def generate(seed):
        rng = random.Random(seed)
        return [make_line("ssh_bruteforce", index, rng, now) for index in range(5)]

    assert generate(42) == generate(42)
    assert generate(42) != generate(43)


def test_simulator_rejects_escape(isolated_store, tmp_path):
    env = {**os.environ, "SECVANTA_LIVE_LOG_DIR": str(tmp_path)}
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--file", "../outside.log", "--count", "1"],
        env=env, capture_output=True, text=True, timeout=20,
    )
    assert result.returncode != 0
    assert "Invalid log file path" in result.stderr
    assert not (tmp_path.parent / "outside.log").exists()


def test_simulator_uses_legacy_live_directory_when_current_name_is_unset(tmp_path):
    env = {**os.environ, "SENTINEL_LIVE_LOG_DIR": str(tmp_path)}
    env.pop("SECVANTA_LIVE_LOG_DIR", None)
    subprocess.run(
        [sys.executable, str(SCRIPT), "--file", "legacy.log", "--scenario", "normal",
         "--count", "1", "--seed", "42"],
        env=env, check=True, capture_output=True, text=True, timeout=20,
    )
    assert (tmp_path / "legacy.log").is_file()


def test_rotation_demo_stages_ingest_markers_and_detect_gap(isolated_store, tmp_path):
    env = {**os.environ, "SECVANTA_LIVE_LOG_DIR": str(tmp_path)}
    monitor = LogTailer([{"path": "auth.log", "source": "auto"}], root=str(tmp_path))

    def stage(number):
        subprocess.run(
            [sys.executable, str(SCRIPT), "--file", "auth.log", "--scenario", "rotation_demo",
             "--rotation-step", str(number), "--seed", "42"],
            env=env, check=True, capture_output=True, text=True, timeout=20,
        )
        while any(result["lines_read"] for result in monitor.poll_once()):
            pass

    try:
        stage(1)
        assert store.get_alerts() == []
        stage(2)
        stage(3)
        brute = [alert for alert in store.get_alerts() if alert["alert_type"] == "brute_force"]
        assert len(brute) == 1
        assert len(brute[0]["evidence"]) == settings.ssh_brute_force_threshold
        stage(4)
        markers = [log for log in store.get_logs() if "demo-marker-" in log["raw_log"]]
        assert len(markers) == 2
        assert {log["hostname"] for log in markers} == {"demo-marker-1", "demo-marker-2"}
        stage(5)
        events = store.get_live_ingestion_events()
        assert sum(event["kind"] == "rotation" for event in events) == 2
        assert any(event["kind"] == "rotation" and event["lines_drained"] == 2 for event in events)
        assert any(event["kind"] == "truncation" and event["possible_gap"] for event in events)
        assert len([alert for alert in store.get_alerts() if alert["alert_type"] == "brute_force"]) == 1
        assert len([log for log in store.get_logs() if "demo-marker-" in log["raw_log"]]) == 2
    finally:
        monitor.close()


def test_rotation_demo_does_not_replace_existing_backup(isolated_store, tmp_path):
    path = tmp_path / "auth.log"
    backup = tmp_path / "auth.log.1"
    path.write_text("original\n")
    backup.write_text("retain\n")
    env = {**os.environ, "SECVANTA_LIVE_LOG_DIR": str(tmp_path)}
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--file", "auth.log", "--scenario", "rotation_demo", "--rotation-step", "2"],
        env=env, capture_output=True, text=True, timeout=20,
    )
    assert result.returncode != 0
    assert path.read_text() == "original\n"
    assert backup.read_text() == "retain\n"
