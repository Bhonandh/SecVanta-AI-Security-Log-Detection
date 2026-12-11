import pytest

from tools import live_smoke
from tools.live_smoke import SmokeTestError, run_smoke


class MockLiveAPI:
    def __init__(self):
        self.status = {
            "running": False,
            "files": [{"path": "existing.log", "source": "ssh"}],
            "lines_processed": 0,
            "alerts_created": 0,
            "last_error": None,
        }
        self.items = []
        self.calls = []

    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path.startswith("/api/live/feed"):
            since = int(path.split("since=", 1)[1])
            items = [item for item in self.items if item["id"] > since]
            return {"items": items, "next_id": items[-1]["id"] if items else since}
        if path == "/api/live/status":
            return dict(self.status)
        if path == "/api/live/config":
            self.status["files"] = body["files"]
            return {"files": body["files"]}
        if path == "/api/live/start":
            self.status["running"] = True
            return dict(self.status)
        if path == "/api/live/stop":
            self.status["running"] = False
            return dict(self.status)
        raise AssertionError(f"Unexpected API request: {method} {path}")


def test_smoke_assertions_with_mocked_api():
    api = MockLiveAPI()
    scenarios = []

    def simulate(scenario, filename, count, seed):
        scenarios.append((scenario, filename, count, seed))
        api.status["lines_processed"] += count
        if scenario == "ssh_bruteforce":
            api.status["alerts_created"] += 1
            api.items.append({
                "id": 1,
                "alert": {"alert_type": "brute_force"},
                "incident": {"id": "incident-1"},
            })

    result = run_smoke(api, simulate, brute_force_threshold=5, timeout=0.1, poll_interval=0)

    assert [scenario[0] for scenario in scenarios] == ["normal", "ssh_bruteforce"]
    assert scenarios[0][2] == 10
    assert scenarios[1][2] == 5
    assert result["brute_force_alert"] == "brute_force"
    assert api.status["running"] is False
    assert api.status["files"] == [{"path": "existing.log", "source": "ssh"}]


@pytest.mark.parametrize("failure", ["normal_alert", "missing_brute_force"])
def test_smoke_assertions_fail_on_unexpected_results(failure):
    api = MockLiveAPI()

    def simulate(scenario, filename, count, seed):
        assert filename.startswith("live-smoke-") and filename.endswith(".log")
        assert seed == 42
        api.status["lines_processed"] += count
        if failure == "normal_alert" and scenario == "normal":
            api.status["alerts_created"] += 1
            api.items.append({"id": 1, "alert": {"alert_type": "unexpected"}})
        elif failure != "missing_brute_force" and scenario == "ssh_bruteforce":
            api.status["alerts_created"] += 1
            api.items.append({"id": 2, "alert": {"alert_type": "brute_force"}})

    with pytest.raises(SmokeTestError):
        run_smoke(api, simulate, brute_force_threshold=5, timeout=0.01, poll_interval=0)
    assert api.status["running"] is False
    assert api.status["files"] == [{"path": "existing.log", "source": "ssh"}]


def test_smoke_simulator_uses_a_distinct_source_ip_per_run(monkeypatch):
    commands = []

    def fake_run(command, **_kwargs):
        commands.append(command)

    monkeypatch.setattr(live_smoke.subprocess, "run", fake_run)
    live_smoke._run_simulator("ssh_bruteforce", "live-smoke-11111111111141118111111111111111.log", 5, 42)
    live_smoke._run_simulator("ssh_bruteforce", "live-smoke-22222222222242228222222222222222.log", 5, 42)

    source_ips = [
        command[command.index("--source-ip") + 1]
        for command in commands
    ]
    assert len(set(source_ips)) == 2
