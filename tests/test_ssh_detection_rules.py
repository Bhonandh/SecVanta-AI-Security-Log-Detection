import pytest

from config import settings
from database import store
from detections import engine


def _add_ssh(ip, username, status, *, action="", raw=None):
    raw = raw or f"sshd: {status} {username} from {ip}"
    return store.add_log(
        ip, "ssh_login", username, status, raw,
        event_action=action,
    )


def test_ssh_password_spray_uses_configured_distinct_user_threshold(isolated_store):
    for index in range(settings.ssh_password_spray_threshold):
        _add_ssh("192.0.2.61", f"user{index}", "failed")

    alerts = engine.detect_ssh_password_spraying()

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "ssh_password_spraying"
    assert len(alerts[0]["affected_users"]) == settings.ssh_password_spray_threshold
    assert alerts[0]["evidence"]


def test_ssh_invalid_user_abuse_and_resolved_alert_deduplication(isolated_store):
    for index in range(settings.ssh_invalid_user_threshold):
        _add_ssh(
            "192.0.2.62", f"ghost{index}", "failed", action="invalid_user",
            raw=f"Invalid user ghost{index} from 192.0.2.62 port 22",
        )

    first = engine.detect_ssh_invalid_user_abuse()
    assert len(first) == 1
    assert first[0]["alert_type"] == "ssh_invalid_user_abuse"
    assert first[0]["mitre_id"] == "T1087"
    assert store.resolve_alert(first[0]["id"]) is True

    assert engine.detect_ssh_invalid_user_abuse() == []
    assert len(store.get_alerts(resolved=True)) == 1


def test_ssh_success_after_repeated_account_failures(isolated_store):
    for attempt in range(settings.ssh_success_failure_threshold):
        _add_ssh("192.0.2.63", "operator", "failed", raw=f"Failed password {attempt} for operator")
    _add_ssh("192.0.2.63", "operator", "success", raw="Accepted password for operator")

    alerts = engine.detect_ssh_success_after_failures()

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["alert_type"] == "ssh_success_after_failures"
    assert alert["severity"] == "CRITICAL"
    assert alert["affected_users"] == ["operator"]
    assert len(alert["evidence"]) == settings.ssh_success_failure_threshold + 1


def test_ssh_multi_account_and_multi_ip_activity(isolated_store):
    for index in range(settings.ssh_multi_account_threshold):
        _add_ssh("192.0.2.64", f"account{index}", "success")
    for index in range(settings.ssh_multi_ip_threshold):
        _add_ssh(f"198.51.100.{index + 1}", "shared-account", "success")

    multi_account = engine.detect_lateral_movement()
    multi_ip = engine.detect_ssh_multi_ip_activity()

    assert len(multi_account) == 1
    assert multi_account[0]["alert_type"] == "lateral_movement"
    assert len(multi_account[0]["affected_users"]) == settings.ssh_multi_account_threshold
    assert len(multi_ip) == 1
    assert multi_ip[0]["alert_type"] == "ssh_multi_ip_activity"
    assert len(multi_ip[0]["affected_ips"]) == settings.ssh_multi_ip_threshold


def test_ssh_success_without_prior_failures_does_not_alert(isolated_store):
    _add_ssh("192.0.2.65", "normal-user", "success")

    assert engine.detect_ssh_success_after_failures() == []
    assert engine.detect_ssh_password_spraying() == []
    assert engine.detect_ssh_invalid_user_abuse() == []


def test_ssh_multi_ip_activity_ignores_non_ssh_logins(isolated_store):
    for index in range(settings.ssh_multi_ip_threshold):
        store.add_log(f"192.0.2.{index + 10}", "ftp_login", "alice", "success")
    assert engine.detect_ssh_multi_ip_activity() == []