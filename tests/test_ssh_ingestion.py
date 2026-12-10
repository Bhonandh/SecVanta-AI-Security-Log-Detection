from datetime import datetime, timedelta, timezone
from io import BytesIO
import threading

import pytest

import app as app_module
from database import store
from collectors import collector
from collectors.collector import parse_auth_log, parse_auth_log_text


def _syslog_time():
    return datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")


def test_react_dashboard_is_served(client):
    response = client.get("/")

    assert response.status_code == 200
    assert '<div id="root"></div>' in response.text


def test_parser_normalizes_ssh_success_failure_and_invalid_user():
    stamp = _syslog_time()
    text = "\n".join([
        f"{stamp} web01 sshd[100]: Accepted publickey for alice from 192.0.2.10 port 22 ssh2",
        f"{stamp} web01 sshd[101]: Failed password for bob from 192.0.2.11 port 22 ssh2",
        f"{stamp} web01 sshd[102]: Invalid user intruder from 192.0.2.12 port 22",
    ])

    events, errors, ignored, lines_read = parse_auth_log_text(text)

    assert errors == []
    assert ignored == 0
    assert lines_read == 3
    assert [(event["username"], event["status"], event["event_action"]) for event in events] == [
        ("alice", "success", "auth_success"),
        ("bob", "failed", "auth_failure"),
        ("intruder", "failed", "invalid_user"),
    ]
    assert events[0]["source_ip"] == "192.0.2.10"
    assert events[0]["hostname"] == "web01"
    assert events[0]["auth_method"] == "publickey"
    expected_timestamp = datetime.strptime(
        f"{datetime.now(timezone.utc).year} {stamp}", "%Y %b %d %H:%M:%S"
    ).strftime("%Y-%m-%d %H:%M:%S")
    assert events[0]["timestamp"] == expected_timestamp
    assert events[0]["raw_log"] in text


def test_syslog_year_rollover_and_configured_timezone(monkeypatch):
    monkeypatch.delenv("SECVANTA_LOG_TIMEZONE", raising=False)
    monkeypatch.setenv("SENTINEL_LOG_TIMEZONE", "America/Los_Angeles")
    local_now = datetime.now(collector.ZoneInfo("America/Los_Angeles"))
    future = local_now + timedelta(days=3)
    yearless = future.strftime("%b %d %H:%M:%S")
    candidate = datetime.strptime(
        f"{local_now.year} {yearless}", "%Y %b %d %H:%M:%S"
    ).replace(tzinfo=collector.ZoneInfo("America/Los_Angeles"))
    if candidate > local_now:
        candidate = candidate.replace(year=candidate.year - 1)

    assert collector._normalize_syslog_timestamp(yearless) == candidate.astimezone(
        timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S")
    assert collector._normalize_syslog_timestamp("2026-01-01 12:00:00") == (
        "2026-01-01 20:00:00"
    )


def test_existing_auth_log_file_parser_persists_normalized_events(isolated_store, tmp_path):
    line = f"{_syslog_time()} node01 sshd[301]: Accepted password for admin from 192.0.2.30 port 22 ssh2"
    source = tmp_path / "auth.log"
    source.write_text(line + "\n")

    parsed = parse_auth_log(str(source))

    assert len(parsed) == 1
    assert parsed[0]["hostname"] == "node01"
    assert parsed[0]["username"] == "admin"
    assert parsed[0]["raw_log"] == line


def test_ssh_ingestion_runs_processing_in_threadpool(client, monkeypatch):
    thread_names = []
    process_ingestion = app_module._process_ingestion

    def record_worker(*args):
        thread_names.append(threading.current_thread().name)
        return process_ingestion(*args)

    monkeypatch.setattr(app_module, "_process_ingestion", record_worker)
    line = f"{_syslog_time()} node01 sshd[302]: Accepted password for admin from 192.0.2.31 port 22 ssh2"

    response = client.post("/api/ingest/ssh", content=line)

    assert response.status_code == 200
    assert thread_names == ["AnyIO worker thread"]


def test_uploaded_secure_file_is_stored_and_runs_detection(client):
    stamp = _syslog_time()
    lines = [
        f"{stamp} gateway sshd[{100 + attempt}]: Failed password for root from 203.0.113.44 port 22 ssh2"
        for attempt in range(5)
    ]
    response = client.post(
        "/api/ingest/ssh",
        files={"file": ("secure", BytesIO("\n".join(lines).encode()), "text/plain")},
    )

    assert response.status_code == 200
    result = response.json()
    assert result == {
        "lines_read": 5, "ingested": 5, "duplicates": 0,
        "ignored": 0, "errors": [], "alerts_created": 1, "batch_id": result["batch_id"],
    }
    logs = store.get_logs(limit=5)
    assert all(log["hostname"] == "gateway" for log in logs)
    assert all(log["event_type"] == "ssh_login" and log["status"] == "failed" for log in logs)
    assert all("Failed password for root" in log["raw_log"] for log in logs)
    assert store.get_alerts()[0]["alert_type"] == "brute_force"


def test_ssh_reprocessing_does_not_duplicate_logs_or_alerts(client):
    stamp = _syslog_time()
    lines = "\n".join(
        f"{stamp} gateway sshd[{400 + attempt}]: Failed password for root from 203.0.113.45 port 22 ssh2"
        for attempt in range(5)
    )
    first = client.post("/api/ingest/ssh", json={"text": lines})
    alert = store.get_alerts()[0]
    assert store.resolve_alert(alert["id"]) is True

    second = client.post("/api/ingest/ssh", json={"text": lines})

    assert first.json()["alerts_created"] == 1
    assert second.json()["ingested"] == 0
    assert second.json()["duplicates"] == 5
    assert second.json()["alerts_created"] == 0
    assert len(store.get_logs()) == 5
    assert len(store.get_alerts(resolved=True)) == 1


def test_pasted_mixed_input_ingests_valid_events_and_returns_parse_errors(client):
    stamp = _syslog_time()
    text = "\n".join([
        f"{stamp} app01 sshd[200]: Accepted password for operator from 192.0.2.20 port 22 ssh2",
        "not a syslog record",
        f"{stamp} app01 cron[201]: session opened for user root by (uid=0)",
        f"{stamp} app01 sshd[202]: Accepted password from missing-user port 22",
    ])

    response = client.post("/api/ingest/ssh", json={"text": text})

    assert response.status_code == 200
    result = response.json()
    assert result["lines_read"] == 4
    assert result["ingested"] == 1
    assert result["ignored"] == 1
    assert result["alerts_created"] == 0
    assert [error["line"] for error in result["errors"]] == [2, 4]
    assert store.get_logs()[0]["username"] == "operator"
    assert store.get_logs()[0]["raw_log"] == text.splitlines()[0]


def test_ssh_ingestion_rejects_empty_input(client):
    response = client.post("/api/ingest/ssh", json={"text": "  \n"})

    assert response.status_code == 400
    assert "error" in response.json()
    assert store.get_logs() == []


def test_ssh_upload_rejects_path_bearing_filename(client):
    response = client.post(
        "/api/ingest/ssh",
        files={"file": ("../auth.log", BytesIO(b"invalid"), "text/plain")},
    )

    assert response.status_code == 400
    assert "filename" in response.json()["error"].lower()


def test_ssh_ingestion_returns_validation_error_for_invalid_json(client):
    response = client.post("/api/ingest/ssh", content="{", headers={"Content-Type": "application/json"})

    assert response.status_code == 400
    assert response.json() == {"error": "Invalid JSON request body"}


def test_ssh_ingestion_rejects_oversized_body(client):
    response = client.post(
        "/api/ingest/ssh",
        content=b"x" * (5 * 1024 * 1024 + 1),
        headers={"Content-Type": "text/plain"},
    )

    assert response.status_code == 413
    assert "5 mib" in response.json()["error"].lower()
