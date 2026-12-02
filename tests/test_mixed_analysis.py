import json
import sqlite3
from datetime import datetime, timezone

from database import store


def ssh_line(ip="192.0.2.210"):
    stamp = datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")
    return f"{stamp} host sshd[100]: Failed password for admin from {ip} port 40200 ssh2"


def apache_line(ip="192.0.2.211"):
    stamp = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "GET /status HTTP/1.1" 200 4 "-" "SecVanta test"'


def jsonline(source_ip, **fields):
    return json.dumps({
        "timestamp": "2024-02-01T10:00:00Z",
        "source_ip": source_ip,
        "action": "event",
        "user": "analyst",
        "host": "synthetic-host",
        **fields,
    })


def submit(client, text, name="Mixed evidence"):
    return client.post(
        "/api/analysis", params={"source": "mixed"},
        json={"text": text, "name": name},
    )


def test_mixed_submission_classifies_seven_sources_and_retains_line_provenance(client):
    lines = [
        ssh_line(),
        apache_line(),
        jsonline("192.0.2.212", process_name="mimikatz.exe"),
        jsonline("192.0.2.213", action="query", query_type="A", query_name="host.malware.test"),
        jsonline("192.0.2.214", operation="offer", server_id="192.0.2.1", authorized=False),
        jsonline("192.0.2.215", engine="sqlserver", sql="EXEC xp_cmdshell 'whoami'"),
        jsonline("192.0.2.216", engine="postgresql", sql="ALTER ROLE analyst WITH SUPERUSER"),
        "unrecognized record with no source markers",
    ]
    response = submit(client, "\n".join(lines))
    assert response.status_code == 201
    batch = response.json()
    assert batch["source"] == "mixed"
    assert [item["source"] for item in batch["line_results"]] == [
        "ssh", "apache", "edr", "dns", "dhcp", "sqlserver", "postgresql", None,
    ]
    assert [item["line_number"] for item in batch["line_results"]] == list(range(1, 9))
    assert batch["line_results"][-1]["status"] == "unclassified"
    assert [item["raw_line"] for item in batch["line_results"]] == lines
    assert batch["unclassified_lines"] == [batch["line_results"][-1]]
    for event in batch["events"]:
        line = batch["line_results"][event["line_number"] - 1]
        assert event["raw_log"] == line["raw_line"]
        assert event["batch_source"] == line["source"]
    finding_types = {item["alert_type"] for item in batch["alerts"]}
    assert {"edr_suspicious_process", "dns_suspicious_domain", "dhcp_rogue_server",
            "database_suspicious_query", "database_privilege_change"} <= finding_types
    assert all(item["incident_id"] for item in batch["alerts"])
    for alert in batch["alerts"]:
        for evidence in alert["evidence"]:
            assert evidence["line_number"] == next(
                line["line_number"] for line in batch["line_results"]
                if line["raw_line"] == evidence["raw_log"]
            )
            assert evidence["source"] == batch["line_results"][evidence["line_number"] - 1]["source"]
    assert batch["source_counts"]["ssh"]["ingested"] == 1
    assert batch["source_counts"]["apache"]["ingested"] == 1
    assert batch["source_counts"]["edr"]["ingested"] == 1
    assert batch["input_text"] == "\n".join(lines)


def test_mixed_classification_errors_and_unclassified_lines_are_retained(client):
    lines = [
        '{"timestamp":2,"source_ip":"192.0.2.220","action":"event","process_name":"tool.exe"}',
        '{"timestamp":"2024-02-01T10:00:00Z","source_ip":"192.0.2.221","action":"query","query_type":"INVALID","query_name":"host.example.test"}',
        "severity=CRITICAL classification=malware",
    ]
    batch = submit(client, "\n".join(lines)).json()
    assert batch["line_results"][0]["source"] == "edr"
    assert batch["line_results"][0]["status"] == "error"
    assert batch["errors"][0]["line"] == 1
    assert batch["line_results"][1]["source"] == "dns"
    assert batch["line_results"][1]["status"] == "error"
    assert batch["line_results"][2]["status"] == "unclassified"
    assert batch["alerts"] == []


def test_mixed_database_sql_without_source_dialect_is_not_guessed(client):
    line = jsonline("192.0.2.222", sql="DELETE FROM users")
    batch = submit(client, line).json()
    assert batch["line_results"][0]["source"] is None
    assert batch["line_results"][0]["status"] == "unclassified"
    assert batch["alerts"] == []


def test_mixed_iso_syslog_and_conflicting_json_classification(client):
    line = "2024-02-01T10:00:00Z host sshd[100]: Failed password for admin from 192.0.2.210 port 40200 ssh2"
    ambiguous = jsonline("192.0.2.222", process_name="mimikatz.exe", query_name="host.malware.test")
    batch = submit(client, "\n".join([line, ambiguous])).json()
    assert batch["line_results"][0]["source"] == "ssh"
    assert batch["line_results"][0]["format"] == "syslog"
    assert batch["line_results"][0]["status"] == "ingested"
    assert batch["line_results"][1]["status"] == "unclassified"
    assert batch["line_results"][1]["raw_line"] == ambiguous


def test_priority_prefixed_ssh_and_malformed_ambiguous_json_are_retained(client):
    line = "<34>2024-02-01T10:00:00Z host sshd[100]: Failed password for admin from 192.0.2.210 port 40200 ssh2"
    ambiguous = '{"process_name":"mimikatz.exe","query_name":"host.malware.test",'
    batch = submit(client, "\n".join([line, ambiguous])).json()
    assert batch["line_results"][0]["source"] == "ssh"
    assert batch["events"][0]["raw_log"] == line
    assert batch["line_results"][1]["status"] == "unclassified"


def test_mixed_csv_and_structured_syslog_preserve_raw_evidence_and_history(client):
    header = "source,timestamp,source_ip,action,query_type,query_name,process_name"
    row = "dns,2024-02-01T10:00:00Z,192.0.2.230,query,A,host.malware.test,"
    payload = jsonline("192.0.2.230", process_name="mimikatz.exe")
    syslog = f"<14>2024-02-01T10:00:00Z endpoint secvanta-edr: {payload}"
    batch = submit(client, "\n".join([header, row, syslog])).json()
    assert [line["format"] for line in batch["line_results"]] == ["csv_header", "csv", "syslog"]
    assert [line["status"] for line in batch["line_results"]] == ["ignored", "ingested", "ingested"]
    alerts = {item["alert_type"]: item for item in batch["alerts"]}
    assert alerts["dns_suspicious_domain"]["evidence"][0]["raw_log"] == row
    assert alerts["edr_suspicious_process"]["evidence"][0]["raw_log"] == syslog
    assert alerts["dns_suspicious_domain"]["incident_id"] == alerts["edr_suspicious_process"]["incident_id"]
    stored = client.get(f"/api/analysis/{batch['id']}").json()
    assert stored["line_results"] == batch["line_results"]
    assert client.get(f"/api/analysis/{batch['id']}/export/json").json()["input_text"] == "\n".join([header, row, syslog])
    duplicate = submit(client, "\n".join([header, row, syslog])).json()
    assert duplicate["duplicates"] == 2
    assert duplicate["alerts"] == []


def test_csv_malformed_and_syslog_conflicting_source_are_reported(client):
    header = "source,timestamp,source_ip,action,query_type,query_name"
    invalid_csv = "dns,2024-02-01T10:00:00Z,192.0.2.231,query,INVALID,host.test"
    wrong_source = '<14>2024-02-01T10:00:00Z host secvanta-dns: ' + jsonline(
        "192.0.2.232", process_name="mimikatz.exe"
    )
    batch = submit(client, "\n".join([header, invalid_csv, wrong_source])).json()
    assert [line["status"] for line in batch["line_results"]] == ["ignored", "error", "error"]
    assert [error["line"] for error in batch["errors"]] == [2, 3]
    assert batch["alerts"] == []


def test_mixed_report_history_rename_delete_and_exports(client):
    text = "\n".join([
        ssh_line("192.0.2.223"),
        jsonline("192.0.2.224", process_name="mimikatz.exe"),
        "not classified",
    ])
    batch = submit(client, text, "Original report").json()
    batch_id = batch["id"]
    detail = client.get(f"/api/analysis/{batch_id}").json()
    assert detail["input_text"] == text
    assert [line["source"] for line in detail["line_results"]] == ["ssh", "edr", None]
    renamed = client.patch(f"/api/analysis/{batch_id}", json={"name": "Renamed mixed report"}).json()
    assert renamed["name"] == "Renamed mixed report"
    for report_format, content_type in (
        ("json", "application/json"), ("csv", "text/csv"), ("pdf", "application/pdf"),
    ):
        response = client.get(f"/api/analysis/{batch_id}/export/{report_format}")
        assert response.status_code == 200
        assert content_type in response.headers["content-type"]
        if report_format == "json":
            exported = response.json()
            assert exported["input_text"] == text
            assert exported["name"] == "Renamed mixed report"
        elif report_format == "csv":
            assert "Line 1" in response.text or "input_line" in response.text
            assert "edr_suspicious_process" in response.text
        else:
            assert response.content.startswith(b"%PDF")
            assert b"SecVanta Analysis Report" in response.content
    assert client.delete(f"/api/analysis/{batch_id}").status_code == 200
    assert client.get(f"/api/analysis/{batch_id}").status_code == 404


def test_analysis_history_schema_migration_adds_original_input_and_line_table(isolated_store):
    with sqlite3.connect(store.DB_PATH) as conn:
        conn.executescript("""
            CREATE TABLE analysis_batches (
                id TEXT PRIMARY KEY, source TEXT NOT NULL, name TEXT NOT NULL,
                created_at TEXT NOT NULL, status TEXT NOT NULL, lines_read INTEGER NOT NULL,
                ingested INTEGER NOT NULL, duplicates INTEGER NOT NULL, ignored INTEGER NOT NULL,
                errors_json TEXT NOT NULL DEFAULT '[]');
            CREATE TABLE analysis_events (
                batch_id TEXT NOT NULL, log_id INTEGER NOT NULL, inserted INTEGER NOT NULL,
                PRIMARY KEY(batch_id, log_id));
            INSERT INTO analysis_batches VALUES
                ('legacy', 'ssh', 'legacy', '2024-01-01', 'completed', 0, 0, 0, 0, '[]');
        """)
    assert store.list_analysis_batches()[0]["id"] == "legacy"
    with sqlite3.connect(store.DB_PATH) as conn:
        batch_columns = {row[1] for row in conn.execute("PRAGMA table_info(analysis_batches)")}
        event_columns = {row[1] for row in conn.execute("PRAGMA table_info(analysis_events)")}
        assert {"input_text", "source_counts_json"} <= batch_columns
        assert {"line_number", "source"} <= event_columns
        assert conn.execute("SELECT id FROM analysis_batches").fetchone()[0] == "legacy"
