import pytest

from config import load_ioc_ips, load_settings
from database import store
from detections import engine


@pytest.mark.parametrize("paths,status", [
    (["/admin", "/config", "/.env"], 200),
    (["/admin", "/admin", "/admin"], 404),
    (["/admin", "/admin/users", "/admin/settings"], 404),
    (["/admin/.git/.env", "/admin/.git/.env", "/admin/.git/.env"], 404),
    (["/admin", "/config", "/.env"], 302),
])
def test_benign_sensitive_paths_do_not_alert(isolated_store, paths, status):
    for path in paths:
        store.add_log("192.0.2.10", "apache_access", "-", "success", path,
                      method="GET", path=path, status_code=status)
    assert engine.detect_apache_sensitive_path_probing() == []


def test_sixty_requests_are_not_a_default_burst(isolated_store, monkeypatch):
    monkeypatch.delenv("SECVANTA_APACHE_REQUEST_THRESHOLD", raising=False)
    monkeypatch.delenv("SENTINEL_APACHE_REQUEST_THRESHOLD", raising=False)
    monkeypatch.setattr(engine, "settings", load_settings())
    for index in range(60):
        store.add_log("192.0.2.11", "apache_access", "-", "success", str(index),
                      method="GET", path=f"/api/{index}", status_code=200)
    assert engine.detect_apache_abnormal_activity() == []


@pytest.mark.parametrize("auth_method", ["publickey", "certificate"])
def test_key_authenticated_accounts_do_not_alert(isolated_store, auth_method):
    for index in range(engine.settings.ssh_multi_account_threshold):
        store.add_log("192.0.2.12", "ssh_login", f"user{index}", "success",
                      auth_method=auth_method)
    assert engine.detect_lateral_movement() == []


def test_trusted_bastions_do_not_count_toward_ssh_rules(isolated_store, monkeypatch):
    monkeypatch.setenv("SECVANTA_TRUSTED_SOURCES", "192.0.2.0/24, 2001:db8::1")
    for index in range(engine.settings.ssh_multi_account_threshold):
        store.add_log("192.0.2.12", "ssh_login", f"user{index}", "success")
    for ip in ("192.0.2.12", "192.0.2.13", "198.51.100.10"):
        store.add_log(ip, "ssh_login", "shared", "success")
    assert engine.detect_lateral_movement() == []
    assert engine.detect_ssh_multi_ip_activity() == []


def test_distinct_sensitive_paths_and_login_redirect_alert(isolated_store):
    for path, status, raw in [
        ("/.env", 404, "not found"),
        ("/.git/config", 403, "forbidden"),
        ("/admin", 302, "Location: /login"),
    ]:
        store.add_log("192.0.2.14", "apache_access", "-", "failed", raw,
                      method="GET", path=path, status_code=status)
    assert len(engine.detect_apache_sensitive_path_probing()) == 1


def test_distinct_sensitive_paths_with_same_pattern_alert(isolated_store):
    for path in ("/admin/users", "/admin/settings", "/admin/logs"):
        store.add_log("192.0.2.16", "apache_access", "-", "failed", path,
                      method="GET", path=path, status_code=404)
    assert len(engine.detect_apache_sensitive_path_probing()) == 1


def test_multi_account_alert_mapping(isolated_store):
    for index in range(engine.settings.ssh_multi_account_threshold):
        store.add_log("192.0.2.17", "ssh_login", f"user{index}", "success", auth_method="password")
    alert = engine.detect_lateral_movement()[0]
    assert (alert["severity"], alert["mitre_id"], alert["mitre_technique"], alert["tactic"]) == (
        "MEDIUM", "T1078", "Valid Accounts", "Initial Access")
    assert alert["description"].startswith("Multiple accounts accessed from one source")


def test_default_burst_threshold_and_severity(isolated_store, monkeypatch):
    monkeypatch.delenv("SECVANTA_APACHE_REQUEST_THRESHOLD", raising=False)
    monkeypatch.delenv("SENTINEL_APACHE_REQUEST_THRESHOLD", raising=False)
    monkeypatch.setattr(engine, "settings", load_settings())
    for index in range(300):
        store.add_log("192.0.2.15", "apache_access", "-", "success", str(index),
                      method="GET", path=f"/api/{index}", status_code=200)
    alerts = engine.detect_apache_abnormal_activity()
    assert [(alert["alert_type"], alert["severity"]) for alert in alerts] == [("apache_request_burst", "MEDIUM")]


def test_configured_indicator_sources_and_alert(isolated_store, monkeypatch, tmp_path):
    indicator_file = tmp_path / "indicators.txt"
    indicator_file.write_text("# comment\n192.0.2.42 # note\n\n", encoding="utf-8")
    monkeypatch.setenv("SECVANTA_IOC_FILE", str(indicator_file))
    monkeypatch.setenv("SECVANTA_IOC_IPS", "2001:db8::42")
    indicators = load_ioc_ips()
    assert indicators == {"192.0.2.42", "2001:db8::42"}
    monkeypatch.setattr(engine, "KNOWN_BAD_IPS", indicators)
    store.add_log("192.0.2.42", "web_request", "-", "success", "GET /")
    alert = engine.detect_malware_ioc()[0]
    assert alert["severity"] == "HIGH"
    assert "matches a configured indicator list" in alert["description"]