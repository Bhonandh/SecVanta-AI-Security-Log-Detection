import hashlib
import hmac
import json
import socket
import threading
from dataclasses import replace
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

import app as app_module
from app import app
from database import store
from incidents.service import correlate_alerts
from notifications import webhook


@pytest.fixture(autouse=True)
def disable_configured_webhook(monkeypatch):
    for name in (
        "SECVANTA_WEBHOOK_URL",
        "SECVANTA_WEBHOOK_MIN_SEVERITY",
        "SECVANTA_WEBHOOK_SECRET",
        "SECVANTA_WEBHOOK_FORMAT",
        "SECVANTA_PUBLIC_URL",
    ):
        monkeypatch.delenv(name, raising=False)


def config(**changes):
    values = {
        "url": "https://hooks.example.test/services/secret-token",
        "min_severity": "HIGH",
        "secret": "webhook-test-secret",
        "format": "generic",
        "public_url": "https://secvanta.example.test",
    }
    values.update(changes)
    return webhook.WebhookConfig(**values)


def incident(incident_id="INC-TEST-1", severity="HIGH", *, raw_log="private raw line"):
    return {
        "id": incident_id,
        "title": "Brute force activity",
        "severity": severity,
        "risk_score": 75,
        "entities": {
            "ips": ["192.0.2.10"],
            "users": ["admin"],
            "hosts": ["host-a"],
            "paths": ["/login"],
            "domains": ["example.test"],
        },
        "mitre": [["T1110", "Brute Force", "Credential Access"]],
        "first_seen": "2026-12-11 12:00:00",
        "last_seen": "2026-12-11 12:01:00",
        "alerts": [{
            "detection_source": "rule",
            "mitre_id": "T1110",
            "evidence": [{"raw_log": raw_log}],
        }],
        "notes": [{"note": "private analyst note"}],
        "analyses": [{"summary": "private AI summary"}],
    }


def delivery_rows():
    with store._db() as connection:
        return [dict(row) for row in connection.execute(
            "SELECT * FROM webhook_deliveries ORDER BY id"
        )]


def test_webhook_configuration_requires_https_and_valid_options():
    with pytest.raises(ValueError, match="HTTPS"):
        webhook.WebhookConfig(url="http://hooks.example.test/hook")
    with pytest.raises(ValueError, match="severity"):
        webhook.WebhookConfig(url="", min_severity="URGENT")
    with pytest.raises(ValueError, match="format"):
        webhook.WebhookConfig(url="", format="blocks")
    with pytest.raises(ValueError, match="HTTPS"):
        webhook.WebhookConfig(url="https://user:password@hooks.example.test/hook")


def test_payload_is_compact_and_excludes_logs_notes_and_ai_text():
    payload = webhook.build_payload(incident(), config(), timestamp=1796990400)
    body = json.loads(payload)

    assert len(payload) <= 8 * 1024
    assert body["incident_id"] == "INC-TEST-1"
    assert body["severity"] == "HIGH"
    assert body["risk_score"] == 75
    assert body["entity_counts"]["ips"] == 1
    assert body["top_entities"]["ips"] == ["192.0.2.10"]
    assert body["confirmed_mitre_ids"] == ["T1110"]
    assert body["detection_source_mix"] == {"rule": 1, "ml": 0}
    assert body["link"] == "https://secvanta.example.test/#live-incidents"
    encoded = payload.decode()
    for private_value in ("private raw line", "private analyst note", "private AI summary"):
        assert private_value not in encoded


def test_payload_truncates_high_cardinality_fields_to_stay_below_cap():
    large_incident = incident()
    large_incident["entities"]["ips"] = [f"203.0.113.{index}" for index in range(1000)]
    large_incident["alerts"] = [
        {"detection_source": "rule", "mitre_id": f"T{index:05d}"}
        for index in range(1000)
    ]

    body = webhook.build_payload(large_incident, config())
    payload = json.loads(body)

    assert len(body) <= 8 * 1024
    assert payload["entity_counts"]["ips"] == 1000
    assert len(payload["top_entities"]["ips"]) == 3
    assert len(payload["confirmed_mitre_ids"]) <= 32


def test_payload_counts_ml_but_only_confirms_rule_mitre_ids():
    event = incident()
    event["alerts"].append({
        "detection_source": "ml",
        "mitre_id": "T9999",
    })

    body = json.loads(webhook.build_payload(event, config()))

    assert body["detection_source_mix"] == {"rule": 1, "ml": 1}
    assert body["confirmed_mitre_ids"] == ["T1110"]


def test_slack_format_uses_plain_text_with_the_same_incident_fields():
    generic = json.loads(webhook.build_payload(incident(), config(), timestamp=1796990400))
    slack = json.loads(webhook.build_payload(
        incident(), config(format="slack"), timestamp=1796990400,
    ))

    assert set(slack) == {"text"}
    for value in ("INC-TEST-1", "HIGH", "75", "T1110", "192.0.2.10"):
        assert value in slack["text"]
    for field in ("incident_id", "title", "severity", "risk_score", "entity_counts",
                  "top_entities", "confirmed_mitre_ids", "detection_source_mix",
                  "first_seen", "last_seen", "link"):
        assert field in generic


def test_slack_test_payload_is_plain_text():
    payload = json.loads(webhook.build_payload({}, config(format="slack"), test=True))

    assert set(payload) == {"text"}
    assert "test notification" in payload["text"].lower()


def test_test_payload_is_clearly_labeled_and_has_no_incident_data():
    payload = json.loads(webhook.build_payload({}, config(), test=True, timestamp=1796990400))

    assert payload["event"] == "secvanta.webhook.test"
    assert payload["test"] is True
    assert "test" in payload["message"].lower()
    assert "incident_id" not in payload


def test_signature_uses_timestamp_and_exact_body():
    body = b'{"test":true}'
    timestamp = 1796990400

    header = webhook.signature_header("secret", timestamp, body)

    expected = hmac.new(
        b"secret", str(timestamp).encode("ascii") + b"." + body, hashlib.sha256,
    ).hexdigest()
    assert header == f"t={timestamp},v1={expected}"


def test_send_once_attaches_signature_to_the_exact_request_body(monkeypatch):
    connection = FakeConnection(FakeResponse(status=204))
    monkeypatch.setattr(webhook, "_open_pinned_connection", lambda *_args, **_kwargs: connection)
    body = b'{"incident_id":"INC-TEST-1"}'
    timestamp = 1796990400

    webhook.send_once(config(), body, timestamp=timestamp)

    request = connection.requests[0]
    expected = webhook.signature_header("webhook-test-secret", timestamp, body)
    assert request[2] == body
    assert request[3]["X-SecVanta-Signature"] == expected


def test_resolver_rejects_private_or_mixed_dns_answers():
    def private_answer(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

    def mixed_answer(*_args, **_kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 443)),
        ]

    for resolver in (private_answer, mixed_answer):
        with pytest.raises(webhook.WebhookDeliveryError) as error:
            webhook.resolve_public_addresses(
                "hooks.example.test", 443, resolver=resolver,
            )
        assert error.value.error_class == "SSRFBlocked"


@pytest.mark.parametrize("address", ["127.0.0.1", "10.1.2.3", "169.254.169.254", "::1", "fc00::1"])
def test_resolver_rejects_private_literal_addresses(address):
    with pytest.raises(webhook.WebhookDeliveryError) as error:
        webhook.resolve_public_addresses(address, 443)
    assert error.value.error_class == "SSRFBlocked"


class FakeResponse:
    def __init__(self, status=204, content_length=None, body=b""):
        self.status = status
        self._content_length = content_length
        self.body = body
        self.read_count = 0

    def getheader(self, name):
        return self._content_length if name.lower() == "content-length" else None

    def read(self, size=-1):
        self.read_count += 1
        return self.body[:size]


class FakeConnection:
    def __init__(self, response):
        self.response = response
        self.requests = []

    def request(self, method, path, body, headers):
        self.requests.append((method, path, body, headers))

    def getresponse(self):
        return self.response

    def close(self):
        pass


def test_redirect_is_refused_without_following_it(monkeypatch):
    response = FakeResponse(status=302)
    connection = FakeConnection(response)
    monkeypatch.setattr(webhook, "_open_pinned_connection", lambda *_args, **_kwargs: connection)

    with pytest.raises(webhook.WebhookDeliveryError) as error:
        webhook.send_once(config(), b"{}", timestamp=1796990400)

    assert error.value.error_class == "RedirectRefused"
    assert len(connection.requests) == 1


@pytest.mark.parametrize(
    ("response", "error_class"),
    [
        (FakeResponse(status=204, content_length=str(64 * 1024 + 1)), "ResponseTooLarge"),
        (FakeResponse(status=204, content_length="5", body=b"{}"), "TruncatedResponse"),
        (FakeResponse(status=204, body=b"x" * (64 * 1024 + 1)), "ResponseTooLarge"),
    ],
)
def test_response_reads_are_bounded_and_truncation_fails(monkeypatch, response, error_class):
    connection = FakeConnection(response)
    monkeypatch.setattr(webhook, "_open_pinned_connection", lambda *_args, **_kwargs: connection)

    with pytest.raises(webhook.WebhookDeliveryError) as error:
        webhook.send_once(config(), b"{}", timestamp=1796990400)

    assert error.value.error_class == error_class
    if error_class == "ResponseTooLarge" and response._content_length:
        assert response.read_count == 0


def test_worker_applies_threshold_dedupe_and_severity_escalation(isolated_store):
    sends = []
    worker = webhook.WebhookWorker(
        config(), sender=lambda _config, body, _timestamp: sends.append(body) or 204,
    )
    event = incident()

    assert worker.enqueue_incident(incident(severity="MEDIUM")) is False
    assert worker.enqueue_incident(event) is True
    assert worker.enqueue_incident(event) is False
    assert worker.run_once() is True
    assert worker.enqueue_incident(event) is False
    assert worker.enqueue_incident(incident(severity="CRITICAL")) is True
    assert worker.run_once() is True

    assert len(sends) == 2
    rows = delivery_rows()
    assert [(row["incident_id"], row["severity"], row["status"]) for row in rows] == [
        ("INC-TEST-1", "HIGH", "sent"),
        ("INC-TEST-1", "CRITICAL", "sent"),
    ]


def test_dedupe_survives_worker_restart(isolated_store):
    sent = []
    event = incident()
    first_worker = webhook.WebhookWorker(
        config(), sender=lambda *_args: sent.append("first") or 204,
    )
    assert first_worker.enqueue_incident(event) is True
    first_worker.run_once()

    restarted_worker = webhook.WebhookWorker(
        config(), sender=lambda *_args: sent.append("duplicate") or 204,
    )
    assert restarted_worker.enqueue_incident(event) is True
    restarted_worker.run_once()

    assert sent == ["first"]
    assert len(delivery_rows()) == 1


def test_correlation_reports_new_incidents_and_only_severity_escalations(isolated_store):
    timestamp = "2026-12-11 12:00:00"
    first = store.add_alert(
        "brute_force", "HIGH", "192.0.2.44", "raw secret line", "T1110",
        "Brute Force", event_timestamp=timestamp,
    )
    events = []

    first_incident = correlate_alerts([first], notification_events=events)[0]

    assert len(events) == 1
    assert events[0]["id"] == first_incident["id"]
    assert events[0]["detection_source_mix"] == {"rule": 1, "ml": 0}
    assert "evidence" not in events[0]

    second = store.add_alert(
        "critical_activity", "CRITICAL", "192.0.2.44", "another raw line", "",
        "", event_timestamp=timestamp,
    )
    escalations = []
    correlate_alerts([second], notification_events=escalations)

    assert len(escalations) == 1
    assert escalations[0]["severity"] == "CRITICAL"

    third = store.add_alert(
        "other_critical_activity", "CRITICAL", "192.0.2.44", "third raw line", "",
        "", event_timestamp=timestamp,
    )
    no_refire = []
    correlate_alerts([third], notification_events=no_refire)
    assert no_refire == []


def test_analyst_severity_escalation_queues_notification(client):
    alert = store.add_alert(
        "brute_force", "HIGH", "192.0.2.45", "private line", "T1110",
        "Brute Force", event_timestamp="2026-12-11 12:00:00",
    )
    incident_id = correlate_alerts([alert])[0]["id"]
    sent = []
    worker = webhook.WebhookWorker(
        config(), sender=lambda _config, body, _timestamp: sent.append(body) or 204,
    )
    original_worker = app.state.webhook_worker
    app.state.webhook_worker = worker
    webhook.set_active_worker(worker)
    try:
        response = client.patch(
            f"/api/incidents/{incident_id}", json={"severity": "CRITICAL"},
        )

        assert response.status_code == 200
        assert worker.run_once() is True
        assert json.loads(sent[0])["severity"] == "CRITICAL"
    finally:
        webhook.set_active_worker(original_worker)
        app.state.webhook_worker = original_worker


def test_new_correlated_incident_is_queued_after_ingestion(client):
    source_ip = "192.0.2.46"
    stamp = datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")
    text = "\n".join(
        f"{stamp} host sshd[{100 + index}]: Failed password for admin from "
        f"{source_ip} port {40000 + index} ssh2"
        for index in range(5)
    )
    sent = []
    worker = webhook.WebhookWorker(
        config(), sender=lambda _config, body, _timestamp: sent.append(body) or 204,
    )
    original_worker = app.state.webhook_worker
    app.state.webhook_worker = worker
    webhook.set_active_worker(worker)
    try:
        batch = app_module._process_analysis(text, "ssh", "Webhook regression")

        assert batch["alerts_created"] >= 1
        assert worker.run_once() is True
        payload = json.loads(sent[0])
        assert payload["severity"] == "HIGH"
        assert payload["detection_source_mix"]["rule"] >= 1
        assert source_ip in json.dumps(payload)
        assert "Failed password" not in json.dumps(payload)
    finally:
        webhook.set_active_worker(original_worker)
        app.state.webhook_worker = original_worker


def test_retry_backoff_is_bounded_and_attempts_are_persisted(isolated_store):
    now = [0.0]
    sleeps = []
    attempts = []

    def send(_config, _body, _timestamp):
        attempts.append(len(attempts) + 1)
        if len(attempts) < 3:
            raise webhook.WebhookDeliveryError("TimeoutError", retriable=True)
        return 204

    def sleep(seconds):
        sleeps.append(seconds)
        now[0] += seconds

    worker = webhook.WebhookWorker(
        config(), sender=send, clock=lambda: now[0], sleep=sleep,
    )
    assert worker.enqueue_incident(incident()) is True
    worker.run_once()

    row = delivery_rows()[0]
    assert row["status"] == "sent"
    assert row["attempt_count"] == 3
    assert row["status_code"] == 204
    assert sleeps == [1, 2]


def test_worker_limits_outbound_attempts_to_ten_per_minute(isolated_store):
    now = [0.0]
    sleeps = []
    sends = []

    def sleep(seconds):
        sleeps.append(seconds)
        now[0] += seconds

    worker = webhook.WebhookWorker(
        config(),
        sender=lambda *_args: sends.append(now[0]) or 204,
        clock=lambda: now[0],
        sleep=sleep,
    )
    for index in range(11):
        assert worker.enqueue_incident(incident(f"INC-RATE-{index}")) is True
    for _ in range(11):
        assert worker.run_once() is True

    assert len(sends) == 11
    assert sleeps == [60]


def test_queue_drops_oldest_and_counts_it(isolated_store):
    worker = webhook.WebhookWorker(config(), max_queue=1, sender=lambda *_args: 204)

    assert worker.enqueue_incident(incident("INC-OLD")) is True
    assert worker.enqueue_incident(incident("INC-NEW")) is True
    assert worker.status()["counters"]["dropped"] == 1
    worker.run_once()
    worker.run_once()

    rows = delivery_rows()
    assert [(row["incident_id"], row["status"]) for row in rows] == [
        ("INC-OLD", "dropped"),
        ("INC-NEW", "sent"),
    ]


def test_slow_webhook_does_not_hold_ingestion_lock(isolated_store):
    entered = threading.Event()
    release = threading.Event()

    def slow_sender(*_args):
        entered.set()
        release.wait(timeout=3)
        raise webhook.WebhookDeliveryError("TimeoutError", retriable=False)

    worker = webhook.WebhookWorker(config(), sender=slow_sender)
    worker.start()
    try:
        assert worker.enqueue_incident(incident()) is True
        assert entered.wait(timeout=2)
        assert app_module._ingest_lock.acquire(blocking=False)
        app_module._ingest_lock.release()
    finally:
        release.set()
        worker.stop()


def test_notifications_test_route_requires_auth(isolated_store, monkeypatch):
    app.dependency_overrides.clear()
    monkeypatch.setattr(
        app_module,
        "settings",
        replace(app_module.settings, auth_username="analyst", auth_password="long-test-password"),
    )
    try:
        with TestClient(app) as unauthenticated:
            response = unauthenticated.post("/api/notifications/test")
        assert response.status_code == 401
    finally:
        app.dependency_overrides.clear()


def test_test_endpoint_returns_no_secret_or_url(client, monkeypatch, caplog):
    config_value = config()
    worker = webhook.WebhookWorker(config_value, sender=lambda *_args: 204)
    worker.start()
    original_worker = app.state.webhook_worker
    app.state.webhook_worker = worker
    monkeypatch.setattr(app_module, "_manual_rate_hits", {})
    try:
        response = client.post("/api/notifications/test")

        assert response.status_code == 200
        assert response.json() == {
            "status": "sent", "http_status": 204, "error_class": None,
            "attempt_count": 1,
        }
        assert config_value.url not in response.text
        assert config_value.secret not in response.text
        assert config_value.url not in caplog.text
        assert config_value.secret not in caplog.text
    finally:
        worker.stop()
        app.state.webhook_worker = original_worker


def test_live_status_exposes_host_only_and_delivery_counters(client, monkeypatch):
    config_value = config()
    worker = webhook.WebhookWorker(config_value)
    original_worker = getattr(app.state, "webhook_worker", None)
    app.state.webhook_worker = worker
    try:
        response = client.get("/api/live/status")
        assert response.status_code == 200
        notifications = response.json()["notifications"]
        assert notifications["configured"] is True
        assert notifications["host"] == "hooks.example.test"
        assert notifications["counters"]["sent"] == 0
        assert config_value.url not in response.text
        assert config_value.secret not in response.text
    finally:
        if original_worker is None:
            app.state.__dict__.pop("webhook_worker", None)
        else:
            app.state.webhook_worker = original_worker


def test_test_endpoint_rate_limit_returns_retry_after(client, monkeypatch):
    worker = webhook.WebhookWorker(config(), sender=lambda *_args: 204)
    worker.start()
    original_worker = getattr(app.state, "webhook_worker", None)
    app.state.webhook_worker = worker
    monkeypatch.setattr(app_module, "_manual_rate_hits", {})
    monkeypatch.setattr(app_module, "_MANUAL_ANALYSIS_RATE_LIMIT", 1)
    monkeypatch.setattr(app_module, "_MANUAL_ANALYSIS_RATE_WINDOW", 60)
    try:
        first = client.post("/api/notifications/test")
        second = client.post("/api/notifications/test")
        assert first.status_code == 200
        assert second.status_code == 429
        assert int(second.headers["Retry-After"]) > 0
    finally:
        worker.stop()
        if original_worker is None:
            app.state.__dict__.pop("webhook_worker", None)
        else:
            app.state.webhook_worker = original_worker

