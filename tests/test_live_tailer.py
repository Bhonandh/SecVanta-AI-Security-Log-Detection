import sqlite3

import pytest

import app as app_module
from database import store
from live.tailer import LogTailer, MAX_READ_BYTES


def ssh_line(index, stamp="2024-01-02T03:04:05Z", ip="192.0.2.40"):
    return f"{stamp} host sshd[{index}]: Failed password for admin from {ip} port {40000 + index} ssh2"


def tailer(root, name="auth.log", source="ssh", **kwargs):
    return LogTailer([{"path": name, "source": source}], root=str(root), **kwargs)


def test_resume_and_partial_lines(isolated_store, tmp_path):
    path = tmp_path / "auth.log"
    first, second = ssh_line(1), ssh_line(2)
    path.write_text(first + "\n" + second[:20])
    assert tailer(tmp_path).poll_once()[0]["lines_read"] == 1
    assert store.get_live_offset(str(path))["offset"] == len((first + "\n").encode())
    with path.open("a") as out:
        out.write(second[20:] + "\n")
    assert tailer(tmp_path).poll_once()[0]["lines_read"] == 1
    assert tailer(tmp_path).poll_once()[0]["lines_read"] == 0
    batches = store.list_analysis_batches()
    assert len(batches) == 1
    batch = store.get_analysis_batch(batches[0]["id"])
    assert batch["lines_read"] == 2
    assert [item["file_line_number"] for item in batch["line_results"]] == [1, 2]
    assert [item["path"] for item in batch["line_results"]] == ["auth.log", "auth.log"]
    assert {item["raw_log"] for item in batch["events"]} == {first, second}


def test_tailer_accepts_legacy_live_directory_and_prefers_secventa_name(isolated_store, tmp_path, monkeypatch):
    legacy_root = tmp_path / "legacy"
    current_root = tmp_path / "current"
    legacy_root.mkdir()
    current_root.mkdir()
    monkeypatch.delenv("SECVANTA_LIVE_LOG_DIR", raising=False)
    monkeypatch.setenv("SENTINEL_LIVE_LOG_DIR", str(legacy_root))
    assert LogTailer([], root=None).root == str(legacy_root)

    monkeypatch.setenv("SECVANTA_LIVE_LOG_DIR", str(current_root))
    assert LogTailer([], root=None).root == str(current_root)


def test_live_offsets_migrate_discard_state_additively(tmp_path, monkeypatch):
    database = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(database) as connection:
        connection.execute(
            """CREATE TABLE live_offsets (
                path TEXT PRIMARY KEY, inode INTEGER NOT NULL, device INTEGER NOT NULL,
                offset INTEGER NOT NULL, line_number INTEGER NOT NULL,
                head_size INTEGER NOT NULL DEFAULT 0, head_hash TEXT NOT NULL DEFAULT ''
            )"""
        )
    monkeypatch.setattr(store, "DB_PATH", str(database))
    with store._db() as connection:
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(live_offsets)")}
    assert "discarding_line" in columns


def test_rotation_and_truncation(isolated_store, tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(ssh_line(1) + "\n")
    monitor = tailer(tmp_path)
    monitor.poll_once()
    path.rename(tmp_path / "auth.log.1")
    path.write_text(ssh_line(2) + "\n")
    monitor.poll_once()
    with path.open("w") as out:
        out.write(ssh_line(3, ip="192.0.2.1") + "\n")
    monitor.poll_once()
    batch = store.get_analysis_batch(store.list_analysis_batches()[0]["id"])
    assert {event["raw_log"] for event in batch["events"]} == {
        ssh_line(1), ssh_line(2), ssh_line(3, ip="192.0.2.1")
    }
    assert [item["file_line_number"] for item in batch["line_results"]] == [1, 1, 1]


def test_missing_file_and_blank_lines(isolated_store, tmp_path):
    monitor = tailer(tmp_path)
    assert monitor.poll_once()[0]["missing"] is True
    (tmp_path / "auth.log").write_text("\n" + ssh_line(1) + "\n")
    result = monitor.poll_once()[0]
    assert result["lines_read"] == 2
    assert result["ingested"] == 1


def test_auto_identifies_each_line(isolated_store, tmp_path):
    path = tmp_path / "mixed.log"
    apache = ('192.0.2.50 - - [02/Jan/2024:03:04:05 +0000] '
              '"GET /health HTTP/1.1" 200 1 "-" "test"')
    path.write_text(ssh_line(1) + "\n" + apache + "\n")
    monitor = tailer(tmp_path, "mixed.log", "auto")
    monitor.poll_once()
    monitor.close()
    batch = store.get_analysis_batch(store.list_analysis_batches()[0]["id"])
    assert [line["source"] for line in batch["line_results"]] == ["ssh", "apache"]
    assert [line["file_line_number"] for line in batch["line_results"]] == [1, 2]


@pytest.mark.parametrize("filename", ["../outside", "/etc/passwd", "a/../outside", "a//b", "a\\b"])
def test_rejects_traversal(isolated_store, tmp_path, filename):
    with pytest.raises(ValueError):
        tailer(tmp_path, filename)


def test_rejects_symlink_escape_and_symlink_swap(isolated_store, tmp_path):
    root = tmp_path / "logs"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.write_text(ssh_line(1) + "\n")
    (root / "link").symlink_to(outside)
    with pytest.raises(ValueError):
        tailer(root, "link")
    monitor = tailer(root, "auth.log")
    (root / "auth.log").symlink_to(outside)
    with pytest.raises(ValueError):
        monitor.poll_once()
    assert store.get_logs() == []


def test_batch_limit_and_event_time_with_injected_clock(isolated_store, tmp_path, monkeypatch):
    path = tmp_path / "auth.log"
    lines = [ssh_line(index) for index in range(5)]
    path.write_text("\n".join(lines) + "\n")
    monkeypatch.setattr(store, "now_ts", lambda: "2099-01-01 00:00:00")
    monitor = tailer(tmp_path, batch_lines=3)
    assert monitor.poll_once()[0]["lines_read"] == 3
    assert monitor.poll_once()[0]["lines_read"] == 2
    batch = store.get_analysis_batch(store.list_analysis_batches()[0]["id"])
    alerts = [item for item in batch["alerts"] if item["alert_type"] == "brute_force"]
    assert len(alerts) == 1
    assert alerts[0]["event_timestamp"] == "2024-01-02 03:04:05"
    assert {item["raw_log"] for item in alerts[0]["evidence"]} == set(lines)
    assert {item["file_path"] for item in alerts[0]["evidence"]} == {"auth.log"}
    assert {item["file_line_number"] for item in alerts[0]["evidence"]} == set(range(1, 6))


def test_failed_detection_does_not_advance_checkpoint(isolated_store, tmp_path, monkeypatch):
    path = tmp_path / "auth.log"
    path.write_text(ssh_line(1) + "\n")
    monitor = tailer(tmp_path)
    original = app_module.run_all

    def fail(**_kwargs):
        raise RuntimeError("detection failed")

    monkeypatch.setattr(app_module, "run_all", fail)
    with pytest.raises(RuntimeError, match="detection failed"):
        monitor.poll_once()
    assert store.get_live_offset(str(path))["offset"] == 0
    assert store.list_analysis_batches() == []
    monkeypatch.setattr(app_module, "run_all", original)
    assert monitor.poll_once()[0]["ingested"] == 1


def test_oversized_unterminated_line_is_not_silently_discarded(isolated_store, tmp_path):
    path = tmp_path / "auth.log"
    path.write_bytes(b"x" * (MAX_READ_BYTES + 1))
    with pytest.raises(ValueError, match="Unterminated"):
        tailer(tmp_path).poll_once()
    assert store.get_live_offset(str(path))["offset"] == 0


def test_restart_resumes_renamed_inode_before_current_file(isolated_store, tmp_path):
    path = tmp_path / "auth.log"
    lines = [ssh_line(index) for index in range(1, 5)]
    path.write_text("\n".join(lines[:3]) + "\n")
    monitor = tailer(tmp_path, batch_lines=1)
    assert monitor.poll_once()[0]["lines_read"] == 1
    monitor.close()
    path.rename(tmp_path / "auth.log.1")
    path.write_text(lines[3] + "\n")
    monitor = tailer(tmp_path, batch_lines=1)
    for _ in range(4):
        monitor.poll_once()
    monitor.close()
    batch = store.get_analysis_batch(store.list_analysis_batches()[0]["id"])
    assert {item["raw_log"] for item in batch["events"]} == set(lines)
    assert [event["kind"] for event in store.get_live_ingestion_events()] == ["rotation"]
    assert store.get_live_ingestion_events()[0]["lines_drained"] == 2


def test_restart_missing_rotated_file_reports_possible_gap(isolated_store, tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(ssh_line(1) + "\n")
    monitor = tailer(tmp_path)
    monitor.poll_once()
    monitor.close()
    replacement = tmp_path / "replacement.log"
    replacement.write_text(ssh_line(2) + "\n")
    path.unlink()
    replacement.rename(path)
    tailer(tmp_path).poll_once()
    events = store.get_live_ingestion_events()
    assert len(events) == 1
    assert events[0]["kind"] == "possible_gap"
    assert events[0]["possible_gap"] == 1
    assert events[0]["detail"] == "Rotated file missing after restart"


def test_renamed_unlinked_file_is_drained_from_open_handle(isolated_store, tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(ssh_line(1) + "\n")
    monitor = tailer(tmp_path)
    monitor.poll_once()
    writer = path.open("a")
    path.rename(tmp_path / "old.log")
    path.write_text(ssh_line(4) + "\n")
    writer.write(ssh_line(2) + "\n" + ssh_line(3) + "\n")
    writer.flush()
    (tmp_path / "old.log").unlink()
    writer.close()
    monitor.poll_once()
    monitor.close()
    batch = store.get_analysis_batch(store.list_analysis_batches()[0]["id"])
    assert {item["raw_log"] for item in batch["events"]} == {ssh_line(n) for n in range(1, 5)}
    events = store.get_live_ingestion_events()
    assert len(events) == 1
    assert events[0]["kind"] == "rotation"
    assert events[0]["lines_drained"] == 2


def test_copytruncate_regrown_with_changed_head_reports_gap(isolated_store, tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(ssh_line(1) + "\n")
    monitor = tailer(tmp_path)
    monitor.poll_once()
    path.write_text(ssh_line(2) + "\n" + ssh_line(3) + "\n")
    monitor.poll_once()
    monitor.close()
    events = store.get_live_ingestion_events()
    assert len(events) == 1
    assert events[0]["kind"] == "truncation"
    assert events[0]["possible_gap"] == 1
    assert len(store.get_logs()) == 3


def test_restart_finds_rotated_file_previously_seen_empty(isolated_store, tmp_path):
    path = tmp_path / "auth.log"
    path.touch()
    monitor = tailer(tmp_path)
    monitor.poll_once()
    monitor.close()
    path.rename(tmp_path / "old.log")
    (tmp_path / "old.log").write_text(ssh_line(1) + "\n")
    path.write_text(ssh_line(2) + "\n")
    monitor = tailer(tmp_path)
    monitor.poll_once()
    monitor.close()
    assert {item["raw_log"] for item in store.get_logs()} == {ssh_line(1), ssh_line(2)}


def test_rolling_batch_does_not_reclassify_old_evidence_as_new(isolated_store, tmp_path, monkeypatch):
    path = tmp_path / "auth.log"
    path.write_text("\n".join(ssh_line(index) for index in range(5)) + "\n")
    monitor = tailer(tmp_path)
    monitor.poll_once()
    batch = store.get_analysis_batch(store.list_analysis_batches()[0]["id"])
    alert = next(item for item in batch["alerts"] if item["alert_type"] == "brute_force")
    original_snapshot = alert["incident_snapshot"]
    store.update_incident(alert["incident_id"], summary="Analyst changed this incident")
    original_run_all = app_module.run_all
    observed = []

    def run_all(**kwargs):
        observed.append(store.is_new_batch_evidence(alert["evidence"]))
        return original_run_all(**kwargs)

    monkeypatch.setattr(app_module, "run_all", run_all)
    with path.open("a") as out:
        out.write(ssh_line(6, ip="192.0.2.41") + "\n")
    monitor.poll_once()
    monitor.close()
    assert observed and not any(observed)
    batch = store.get_analysis_batch(batch["id"])
    assert len([item for item in batch["alerts"] if item["alert_type"] == "brute_force"]) == 1
    assert batch["alerts"][0]["incident_snapshot"] == original_snapshot
