import base64
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

import app as app_module
from collectors import collector
from config import KNOWN_BAD_IPS, get_env, load_settings
from database import store
from detections import engine
from tools import live_smoke


@pytest.mark.parametrize("source", ["web_request", "apache_access"])
@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/search?q=select%20name%20from%20catalog", False),
        ("/select/items/from/store", False),
        ("/search?q=1%20UNION%20SELECT%20password%20FROM%20users", True),
        ("/search?q=%27%20OR%201%3D1", True),
        ("/search?q=DROP%20TABLE%20users", True),
        ("/search?q=INSERT%20INTO%20users", True),
        ("/search?q=sleep(5)", True),
        ("/search?q=benchmark(1,1)", True),
    ],
)
def test_web_sql_signatures(isolated_store, source, path, expected):
    store.add_log("192.0.2.40", source, "-", "failed", f"GET {path} HTTP/1.1", path=path)
    detector = engine.detect_sql_injection if source == "web_request" else engine.detect_apache_sql_injection
    alerts = detector()
    assert bool(alerts) is expected
    if expected:
        assert alerts[0]["mitre_id"] == "T1190"
        assert alerts[0]["severity"] == "HIGH"


def test_ioc_excludes_documentation_addresses_and_accepts_explicit_indicators(isolated_store, monkeypatch):
    monkeypatch.setattr(engine, "KNOWN_BAD_IPS", frozenset())
    for ip in ("192.0.2.1", "198.51.100.22", "203.0.113.99", "45.33.32.156"):
        store.add_log(ip, "web_request", "-", "success", "GET /")
    assert engine.detect_malware_ioc() == []
    assert {alert["source_ip"] for alert in engine.detect_malware_ioc(extra_ips=["45.33.32.156"])} == {"45.33.32.156"}
    assert {alert["source_ip"] for alert in engine.detect_malware_ioc(extra_ips=["192.0.2.1"])} == {"192.0.2.1"}


def test_malware_simulator_uses_configured_indicators(monkeypatch):
    monkeypatch.setattr(collector, "_malware_simulation_index", 0)
    monkeypatch.setattr(collector, "add_log", lambda *args: None)
    generated = [collector.simulate_malware() for _ in KNOWN_BAD_IPS]
    assert set(generated) == KNOWN_BAD_IPS


@pytest.mark.parametrize(
    ("name", "attribute", "legacy", "modern", "legacy_value", "modern_value"),
    [
        ("PORT", "port", "8123", "8124", 8123, 8124),
        ("DEBUG", "debug", "true", "false", True, False),
        ("SSH_BRUTE_FORCE_THRESHOLD", "ssh_brute_force_threshold", "9", "10", 9, 10),
        ("APACHE_404_THRESHOLD", "apache_404_threshold", "11", "12", 11, 12),
        ("DNS_QUERY_THRESHOLD", "dns_query_threshold", "31", "32", 31, 32),
        ("ENV", "environment", "development", "production", "development", "production"),
        ("USERNAME", "auth_username", "old-user", "new-user", "old-user", "new-user"),
        ("PASSWORD", "auth_password", "old-test-password", "new-test-password",
         "old-test-password", "new-test-password"),
    ],
)
def test_settings_support_both_names_with_new_precedence(
        monkeypatch, name, attribute, legacy, modern, legacy_value, modern_value):
    monkeypatch.delenv(f"SECVANTA_{name}", raising=False)
    monkeypatch.setenv(f"SENTINEL_{name}", legacy)
    assert getattr(load_settings(), attribute) == legacy_value
    monkeypatch.setenv(f"SECVANTA_{name}", modern)
    assert getattr(load_settings(), attribute) == modern_value
    monkeypatch.delenv(f"SENTINEL_{name}")
    assert getattr(load_settings(), attribute) == modern_value


def test_empty_new_name_does_not_fall_back(monkeypatch):
    monkeypatch.setenv("SENTINEL_PASSWORD", "old-test-password")
    monkeypatch.setenv("SECVANTA_PASSWORD", "")
    assert get_env("PASSWORD", "default") == ""
    assert load_settings().auth_password == ""


@pytest.mark.parametrize(("name", "attribute"), [("DATA_FILE", "data_file"), ("SQLITE_FILE", "sqlite_file")])
def test_storage_paths_use_new_name_before_legacy(monkeypatch, tmp_path, name, attribute):
    legacy = str(tmp_path / "legacy")
    modern = str(tmp_path / "modern")
    monkeypatch.delenv(f"SECVANTA_{name}", raising=False)
    monkeypatch.setenv(f"SENTINEL_{name}", legacy)
    assert getattr(load_settings(), attribute) == legacy
    monkeypatch.setenv(f"SECVANTA_{name}", modern)
    assert getattr(load_settings(), attribute) == modern


def test_direct_timezone_reader_uses_new_name_before_legacy(monkeypatch):
    monkeypatch.setenv("SENTINEL_LOG_TIMEZONE", "UTC")
    monkeypatch.delenv("SECVANTA_LOG_TIMEZONE", raising=False)
    assert collector._normalize_syslog_timestamp("2026-01-02T12:00:00") == "2026-01-02 12:00:00"
    monkeypatch.setenv("SECVANTA_LOG_TIMEZONE", "America/New_York")
    assert collector._normalize_syslog_timestamp("2026-01-02T12:00:00") == "2026-01-02 17:00:00"


def test_origin_and_demo_readers_support_aliases_and_precedence(client, monkeypatch):
    monkeypatch.setenv("SENTINEL_ALLOWED_ORIGINS", "https://legacy.example")
    monkeypatch.delenv("SECVANTA_ALLOWED_ORIGINS", raising=False)
    monkeypatch.setenv("SENTINEL_DEMO_MODE", "true")
    monkeypatch.delenv("SECVANTA_DEMO_MODE", raising=False)
    assert app_module._demo_mode_enabled()
    assert client.put("/api/live/config", json={"ai_auto": False},
                      headers={"Origin": "https://legacy.example"}).status_code == 200
    assert client.post("/api/live/ml/seed-baseline", json={}).status_code == 422
    monkeypatch.setenv("SECVANTA_ALLOWED_ORIGINS", "https://modern.example")
    monkeypatch.setenv("SECVANTA_DEMO_MODE", "false")
    assert not app_module._demo_mode_enabled()
    assert client.put("/api/live/config", json={"ai_auto": False},
                      headers={"Origin": "https://legacy.example"}).status_code == 403
    assert client.put("/api/live/config", json={"ai_auto": False},
                      headers={"Origin": "https://modern.example"}).status_code == 200
    assert client.post("/api/live/ml/seed-baseline", json={}).status_code == 403


def test_live_smoke_credentials_support_aliases(monkeypatch):
    monkeypatch.setenv("SENTINEL_USERNAME", "legacy")
    monkeypatch.setenv("SENTINEL_PASSWORD", "legacy-password")
    monkeypatch.delenv("SECVANTA_USERNAME", raising=False)
    monkeypatch.delenv("SECVANTA_PASSWORD", raising=False)
    captured = []

    def run_smoke(api, *args, **kwargs):
        captured.append(api.headers["Authorization"])
        return {"normal_lines": 1, "brute_force_lines": 1, "brute_force_alert": "test", "filename": "test"}

    monkeypatch.setattr(live_smoke, "run_smoke", run_smoke)
    assert live_smoke.main([]) == 0
    monkeypatch.setenv("SECVANTA_USERNAME", "modern")
    monkeypatch.setenv("SECVANTA_PASSWORD", "modern-password")
    assert live_smoke.main([]) == 0
    assert captured == [
        "Basic " + base64.b64encode(value.encode()).decode()
        for value in ("legacy:legacy-password", "modern:modern-password")
    ]


@pytest.mark.parametrize(
    ("variables", "password", "bind", "demo"),
    [
        ({"SENTINEL_PASSWORD": "legacy", "SENTINEL_BIND_ADDRESS": "127.0.0.1",
          "SENTINEL_DEMO_MODE": "true"}, "legacy", "127.0.0.1", "true"),
        ({"SECVANTA_PASSWORD": "modern", "SECVANTA_BIND_ADDRESS": "127.0.0.2",
          "SECVANTA_DEMO_MODE": "false", "SENTINEL_PASSWORD": "legacy",
          "SENTINEL_BIND_ADDRESS": "127.0.0.1", "SENTINEL_DEMO_MODE": "true"},
         "modern", "127.0.0.2", "false"),
        ({"SECVANTA_PASSWORD": "", "SENTINEL_PASSWORD": "legacy"}, "", "127.0.0.1", "false"),
        ({"SECVANTA_PASSWORD": "", "SECVANTA_BIND_ADDRESS": "0.0.0.0"}, "", "0.0.0.0", "false"),
    ],
)
def test_compose_environment_compatibility(tmp_path, variables, password, bind, demo):
    if not shutil.which("docker"):
        pytest.skip("Docker Compose is not installed")
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), **variables}
    version = subprocess.run(["docker", "compose", "version"], env=env, capture_output=True, text=True)
    if version.returncode:
        pytest.skip("Docker Compose is not installed")
    compose = Path(__file__).resolve().parents[1] / "docker-compose.yml"
    result = subprocess.run(
        ["docker", "compose", "-f", str(compose), "--env-file", "/dev/null", "config", "--format", "json"],
        env=env, capture_output=True, text=True, check=True,
    )
    service = json.loads(result.stdout)["services"]["sentinelai"]
    assert service["environment"]["SECVANTA_PASSWORD"] == password
    assert service["environment"]["SECVANTA_DEMO_MODE"] == demo
    assert service["ports"][0]["host_ip"] == bind


def test_compose_requires_a_password(tmp_path):
    if not shutil.which("docker"):
        pytest.skip("Docker Compose is not installed")
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path)}
    version = subprocess.run(["docker", "compose", "version"], env=env, capture_output=True, text=True)
    if version.returncode:
        pytest.skip("Docker Compose is not installed")
    compose = Path(__file__).resolve().parents[1] / "docker-compose.yml"
    result = subprocess.run(
        ["docker", "compose", "-f", str(compose), "--env-file", "/dev/null", "config"],
        env=env, capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert "Set SECVANTA_PASSWORD or SENTINEL_PASSWORD" in result.stderr


def test_compose_forwards_ai_provider_and_model_defaults(tmp_path):
    if not shutil.which("docker"):
        pytest.skip("Docker Compose is not installed")
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "SECVANTA_PASSWORD": "compose-test-password",
        "SECVANTA_AI_PROVIDER": "groq",
        "GROQ_MODEL": "test-groq-model",
        "GEMINI_MODEL": "test-gemini-model",
    }
    version = subprocess.run(["docker", "compose", "version"], env=env, capture_output=True, text=True)
    if version.returncode:
        pytest.skip("Docker Compose is not installed")
    compose = Path(__file__).resolve().parents[1] / "docker-compose.yml"
    result = subprocess.run(
        ["docker", "compose", "-f", str(compose), "--env-file", "/dev/null", "config", "--format", "json"],
        env=env, capture_output=True, text=True, check=True,
    )
    service = json.loads(result.stdout)["services"]["sentinelai"]
    assert service["environment"]["SECVANTA_AI_PROVIDER"] == "groq"
    assert service["environment"]["GROQ_MODEL"] == "test-groq-model"
    assert service["environment"]["GEMINI_MODEL"] == "test-gemini-model"
