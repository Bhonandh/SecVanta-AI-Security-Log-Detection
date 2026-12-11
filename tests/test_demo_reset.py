import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "demo_reset.sh"
PASSWORD = "demo-test-password-that-must-not-leak"
API_KEY = "api-test-key-that-must-not-leak"


def _environment(demo_mode="1", password=PASSWORD):
    return {
        "SECVANTA_ENV": "production",
        "SECVANTA_USERNAME": "demo",
        "SECVANTA_PASSWORD": password,
        "SECVANTA_DEMO_MODE": demo_mode,
        "SECVANTA_AI_PROVIDER": "gemini",
        "GEMINI_API_KEY": API_KEY,
        "GEMINI_MODEL": "gemini-2.0-flash",
        "GROQ_MODEL": "llama-3.3-70b-versatile",
        "SECVANTA_RETENTION_DAYS": "30",
    }


def _test_repo(tmp_path, *, with_env=True, demo_mode="1", password=PASSWORD):
    repo = tmp_path / "demo-repo"
    scripts = repo / "scripts"
    scripts.mkdir(parents=True)
    shutil.copy2(SCRIPT, scripts / "demo_reset.sh")
    shutil.copy2(ROOT / "docker-compose.yml", repo / "docker-compose.yml")
    if with_env:
        (repo / ".env").write_text("SECVANTA_PASSWORD=test-only-value\n", encoding="utf-8")

    fake_bin = repo / "fake-bin"
    fake_bin.mkdir()
    docker = fake_bin / "docker"
    docker.write_text(
        """#!/bin/sh
printf '%s\\n' "$*" >> "$DEMO_DOCKER_LOG"
if [ "$1" = compose ] && [ "$2" = config ]; then
    cat "$DEMO_COMPOSE_JSON_FILE"
elif [ "$1" = compose ] && [ "$2" = exec ]; then
    case "$*" in
        *"/api/live/ml/seed-baseline"*) printf 'seed-call\\n' >> "$DEMO_DOCKER_LOG" ;;
    esac
    printf '%s\\n' "$DEMO_STATUS_OUTPUT"
fi
""",
        encoding="utf-8",
    )
    docker.chmod(0o755)
    curl = fake_bin / "curl"
    curl.write_text(
        """#!/bin/sh
printf '%s\\n' "$*" >> "$DEMO_CURL_LOG"
exit 0
""",
        encoding="utf-8",
    )
    curl.chmod(0o755)
    sleep = fake_bin / "sleep"
    sleep.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    sleep.chmod(0o755)

    docker_log = repo / "docker.log"
    curl_log = repo / "curl.log"
    compose = {"services": {"sentinelai": {"environment": _environment(demo_mode, password)}}}
    compose_json = repo / "compose-config.json"
    compose_json.write_text(json.dumps(compose), encoding="utf-8")
    environment = {
        **os.environ,
        "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}",
        "DEMO_DOCKER_LOG": str(docker_log),
        "DEMO_CURL_LOG": str(curl_log),
        "DEMO_COMPOSE_JSON_FILE": str(compose_json),
        "DEMO_STATUS_OUTPUT": (
            "ML model: IsolationForest\\n"
            "LLM model: gemini-2.0-flash\\n"
            "AI provider: gemini configured; automatic triage off\\n"
            "Retention: 30 days\\n"
            "Webhook: Not configured"
        ),
    }
    return repo, environment, docker_log, curl_log


def _run(script, environment, answer="RESET\n"):
    return subprocess.run(
        ["bash", str(script)],
        input=answer,
        text=True,
        capture_output=True,
        env=environment,
        timeout=15,
        check=False,
    )


def test_demo_reset_refuses_missing_env_before_removing_volumes(tmp_path):
    repo, environment, docker_log, _ = _test_repo(tmp_path, with_env=False)

    result = _run(repo / "scripts" / "demo_reset.sh", environment)

    assert result.returncode != 0
    assert "Missing .env" in result.stderr
    assert not docker_log.exists()


def test_demo_reset_refuses_unset_password_before_removing_volumes(tmp_path):
    repo, environment, docker_log, _ = _test_repo(tmp_path, password="")

    result = _run(repo / "scripts" / "demo_reset.sh", environment)

    assert result.returncode != 0
    assert "password" in result.stderr.lower()
    assert "compose down -v" not in docker_log.read_text(encoding="utf-8")
    assert PASSWORD not in result.stdout + result.stderr


@pytest.mark.parametrize(("demo_mode", "seed_expected"), [("1", True), ("0", False)])
def test_demo_reset_seeds_only_when_demo_mode_is_one(tmp_path, demo_mode, seed_expected):
    repo, environment, docker_log, curl_log = _test_repo(tmp_path, demo_mode=demo_mode)

    result = _run(repo / "scripts" / "demo_reset.sh", environment)

    assert result.returncode == 0, result.stderr
    commands = docker_log.read_text(encoding="utf-8")
    assert "compose down -v" in commands
    assert "compose up --build -d" in commands
    assert ("seed-call" in commands) is seed_expected
    assert "/api/health" in curl_log.read_text(encoding="utf-8")
    assert "http://127.0.0.1:8000" in result.stdout
    assert "IsolationForest" in result.stdout
    assert "gemini-2.0-flash" in result.stdout
    assert "Retention: 30 days" in result.stdout
    assert "Webhook: Not configured" in result.stdout
    assert PASSWORD not in result.stdout + result.stderr
    assert API_KEY not in result.stdout + result.stderr


def test_demo_reset_requires_explicit_confirmation_before_destroying_volumes(tmp_path):
    repo, environment, docker_log, _ = _test_repo(tmp_path)

    result = _run(repo / "scripts" / "demo_reset.sh", environment, answer="NO\n")

    assert result.returncode != 0
    assert "compose down -v" not in docker_log.read_text(encoding="utf-8")


def test_demo_reset_rejects_oversized_compose_config_before_removing_volumes(tmp_path):
    repo, environment, docker_log, _ = _test_repo(tmp_path)
    oversized = {
        "services": {
            "sentinelai": {
                "environment": _environment() | {"UNUSED_LARGE_VALUE": "x" * (1024 * 1024)}
            }
        }
    }
    (repo / "compose-config.json").write_text(json.dumps(oversized), encoding="utf-8")

    result = _run(repo / "scripts" / "demo_reset.sh", environment)

    assert result.returncode != 0
    assert "Compose settings" in result.stderr
    assert "compose down -v" not in docker_log.read_text(encoding="utf-8")


def test_compose_forwards_retention_setting():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")

    assert "SECVANTA_RETENTION_DAYS: ${SECVANTA_RETENTION_DAYS:-0}" in compose
