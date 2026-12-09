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
