import json
import asyncio
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

import app as app_module
from ai_engine import providers
from config import settings
from intelligence import intel
from live.tailer import MAX_READ_BYTES, LogTailer, _open_file, validate_path


def test_global_request_limit_covers_generic_ingest(client):
    body = b'{"raw_log":"' + b"x" * (6 * 1024 * 1024) + b'"}'
    response = client.post(
        "/api/ingest", content=body, headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413


def test_request_body_limit_uses_configured_value(monkeypatch):
    monkeypatch.setenv("SECVANTA_MAX_REQUEST_BODY_BYTES", "128")
    middleware = app_module.RequestBodyLimitMiddleware(lambda *_args: None)
    assert middleware.max_bytes == 128


def test_request_body_limit_counts_streamed_chunks_without_content_length():
    messages = iter([
        {"type": "http.request", "body": b"ab", "more_body": True},
        {"type": "http.request", "body": b"cd", "more_body": False},
    ])
    responses = []
    invoked = []

    async def receive():
        return next(messages)

    async def send(message):
        responses.append(message)

    async def downstream(*_args):
        invoked.append(True)

    middleware = app_module.RequestBodyLimitMiddleware(downstream, max_bytes=3)
    asyncio.run(middleware({"type": "http", "headers": []}, receive, send))
    assert not invoked
    assert responses[0]["status"] == 413


@pytest.mark.parametrize(
    ("method", "path", "body", "marker"),
    [
        ("POST", "/api/ingest", {"input": "raw-ingest-secret"}, "raw-ingest-secret"),
        ("PUT", "/api/live/config", {
            "files": [{"path": "auth.log", "source": "raw-config-secret"}],
        }, "raw-config-secret"),
    ],
)
def test_validation_responses_omit_raw_input_values(client, method, path, body, marker):
    response = client.request(method, path, json=body)
    assert response.status_code == 422
    assert marker not in response.text


def test_auth_ip_lockout_covers_rotating_usernames(isolated_store, monkeypatch):
    monkeypatch.setattr(app_module, "settings", replace(
        settings, auth_username="analyst", auth_password="long-test-password",
    ))
    monkeypatch.setattr(app_module, "_auth_failures", {})
    app_module.app.dependency_overrides.clear()
    try:
        with TestClient(app_module.app) as test_client:
            responses = [
                test_client.get("/api/stats", auth=(f"rotating-{index}", "wrong-password"))
                for index in range(10)
            ]
            assert [response.status_code for response in responses] == [401] * 9 + [429]
            assert test_client.get(
                "/api/stats", auth=("analyst", "long-test-password"),
            ).status_code == 429
    finally:
        app_module.app.dependency_overrides.clear()


def test_auth_failure_entries_expire_and_map_stays_capped(monkeypatch):
    now = [10_000]
    monkeypatch.setattr(app_module.time, "time", lambda: now[0])
    stale = ("user", "stale-ip", "stale-name")
    expired_lockout = ("ip", "expired-ip")
    failures = {stale: ([0], 0), expired_lockout: ([9_990], 9_999)}
    monkeypatch.setattr(app_module, "_auth_failures", failures)

    assert not app_module._auth_rate_limited(("user", "fresh-ip", "fresh-name"))
    assert stale not in failures
    assert expired_lockout not in failures

    capacity = app_module._AUTH_FAILURE_MAX_KEYS
    failures.clear()
    failures.update({
        ("user", f"ip-{index}", "name"): ([9_999], 0)
        for index in range(capacity)
    })
    new_key = ("user", "new-ip", "name")
    assert not app_module._auth_rate_limited(new_key)
    assert len(failures) == capacity
    assert new_key in failures


def test_manual_analysis_and_intel_share_limiter_and_retry_after(client, monkeypatch):
    monkeypatch.setattr(app_module, "_manual_rate_hits", {})
    monkeypatch.setattr(app_module, "_MANUAL_ANALYSIS_RATE_LIMIT", 1)
    monkeypatch.setattr(app_module, "_MANUAL_ANALYSIS_RATE_WINDOW", 60)

    alert = app_module.store.add_alert("brute_force", "HIGH", "192.0.2.1", "test alert", "", "")
    incident = app_module.correlate_alerts([alert])[0]
    first = client.get(f"/api/alerts/{alert['id']}/analyze")
    assert first.status_code == 200
    intel_response = client.get("/api/intel/8.8.8.8")
    assert intel_response.status_code == 429
    assert int(intel_response.headers["Retry-After"]) > 0
    incident_response = client.post(f"/api/incidents/{incident['id']}/analyze")
    assert incident_response.status_code == 429


def test_origin_check_matches_scheme_host_and_effective_port(client, monkeypatch):
    monkeypatch.delenv("SECVANTA_ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("SENTINEL_ALLOWED_ORIGINS", raising=False)
    config = {"ai_auto": False}
    assert client.put(
        "/api/live/config", json=config, headers={"Origin": "https://testserver"},
    ).status_code == 403
    assert client.put(
        "/api/live/config", json=config, headers={"Origin": "http://testserver:80"},
    ).status_code == 200
    assert client.put(
        "/api/live/config", json=config, headers={"Origin": "http://testserver:81"},
    ).status_code == 403


def test_forwarded_proto_requires_trusted_proxy_setting(client, monkeypatch):
    monkeypatch.delenv("SECVANTA_ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("SENTINEL_ALLOWED_ORIGINS", raising=False)
    headers = {"Origin": "https://testserver", "X-Forwarded-Proto": "https"}
    monkeypatch.setenv("SECVANTA_TRUSTED_PROXY", "false")
    assert client.put("/api/live/config", json={"ai_auto": False}, headers=headers).status_code == 403
    monkeypatch.setenv("SECVANTA_TRUSTED_PROXY", "true")
    assert client.put("/api/live/config", json={"ai_auto": False}, headers=headers).status_code == 200


@pytest.mark.parametrize("path", ["logs/auth\n.log", "logs/auth\r.log", "logs/auth\t.log", "logs/auth\x7f.log"])
def test_live_paths_reject_control_characters(tmp_path, path):
    with pytest.raises(ValueError):
        validate_path(str(tmp_path), path)


def test_live_directory_rejects_control_characters(tmp_path):
    with pytest.raises(ValueError):
        validate_path(f"{tmp_path}\nforged", "auth.log")


def test_tailer_error_escapes_control_characters_in_display_path(isolated_store, tmp_path):
    path = tmp_path / "auth.log"
    path.write_bytes(b"x" * (MAX_READ_BYTES + 1))
    monitor = LogTailer([{"path": "auth.log", "source": "ssh"}], root=str(tmp_path))
    stream, _ = _open_file(str(tmp_path), "auth.log")
    try:
        with pytest.raises(ValueError) as error:
            monitor._read_batch(monitor.files[0], stream, "auth\nforged.log")
        assert "\n" not in str(error.value)
        assert r"\n" in str(error.value)
    finally:
        stream.close()
        monitor.close()


class FakeResponse:
    def __init__(self, body, headers=None):
        self.body = body
        self.headers = headers or {}
        self.status = 200
        self.read_sizes = []

    def read(self, size=-1):
        self.read_sizes.append(size)
        return self.body if size < 0 else self.body[:size]

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def _provider_response(provider_class):
    result = {
        "summary": "Observed activity",
        "attack_interpretation": "Rule evidence is available",
        "impact": "Impact is not yet established",
    }
    if provider_class is providers.GeminiProvider:
        return json.dumps({
            "candidates": [{"content": {"parts": [{"text": json.dumps(result)}]}}],
        }).encode()
    return json.dumps({
        "choices": [{"message": {"content": json.dumps(result)}}],
    }).encode()


@pytest.mark.parametrize("provider_class", [providers.GeminiProvider, providers.GroqProvider])
@pytest.mark.parametrize("length_mode", ["oversized", "truncated"])
def test_provider_response_size_or_truncation_uses_rule_fallback(
        monkeypatch, provider_class, length_mode):
    from http_response import MAX_UPSTREAM_RESPONSE_BYTES

    body = _provider_response(provider_class)
    declared_size = (
        MAX_UPSTREAM_RESPONSE_BYTES + 1 if length_mode == "oversized" else len(body) + 1
    )
    response = FakeResponse(body, {"Content-Length": str(declared_size)})
    monkeypatch.setattr(providers.urllib.request, "urlopen", lambda *_args, **_kwargs: response)
    result = providers.analyze_incident(
        {"id": "test", "alerts": [], "entities": {}},
        provider_class(api_key="test-api-key"),
    )
    assert result["provider"] == "fallback"
    assert result["label"] == "Rule-based fallback"


def test_response_read_cap_is_configurable_and_bounded(monkeypatch):
    import http_response

    monkeypatch.setattr(http_response, "MAX_UPSTREAM_RESPONSE_BYTES", 8)
    response = FakeResponse(b'{"ok":true}')
    with pytest.raises(ValueError):
        http_response.read_limited_response(response)
    assert response.read_sizes == [9]


def test_intel_rejects_oversized_response(monkeypatch):
    from http_response import MAX_UPSTREAM_RESPONSE_BYTES

    response = FakeResponse(
        b'{"data":{"abuseConfidenceScore":0}}',
        {"Content-Length": str(MAX_UPSTREAM_RESPONSE_BYTES + 1)},
    )
    monkeypatch.setattr(intel.urllib.request, "urlopen", lambda *_args, **_kwargs: response)
    data, state = intel._get_json("https://api.example.test/check", {})
    assert data is None
    assert state["status"] == "unavailable"
