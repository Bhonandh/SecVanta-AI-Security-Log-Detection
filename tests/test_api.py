from database import store
from incidents.service import correlate_alerts


def test_health_endpoint_returns_ok(client):
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_missing_api_route_uses_consistent_error_envelope(client):
    response = client.get("/api/does-not-exist")

    assert response.status_code == 404
    assert response.json() == {"error": "Not Found"}


def test_source_counts_and_records_cover_all_persisted_events(client):
    sources = ["ssh_login", "apache_access", "edr", "dns", "dhcp", "sqlserver_audit", "postgresql_audit"]
    for source in sources:
        store.add_log("192.0.2.1", source, "alice", "success", f"{source} record")
    for number in range(501):
        store.add_log("192.0.2.2", "dns", "bob", "failed", f"query {number}")
    counts = client.get("/api/dashboard/event-counts").json()
    assert counts["dns"] == 502
    for source in sources:
        result = client.get("/api/dashboard/records", params={"kind": "events", "source": source, "limit": 1})
        assert result.status_code == 200
        assert result.json()["total"] == counts[source]
        assert result.json()["items"][0]["event_type"] == source
    filtered = client.get("/api/dashboard/records", params={
        "kind": "events", "source": "dns", "status": "failed", "search": "query 500",
    }).json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["raw_log"] == "query 500"
    assert client.get("/api/dashboard/records", params={"kind": "events", "source": "invalid"}).status_code == 422


def test_dashboard_records_match_kpis_and_support_pagination_and_filters(client):
    store.add_log("192.0.2.1", "ssh_login", "alice", "failed", "failed alice")
    store.add_log("192.0.2.2", "apache_access", "-", "success", "GET /home", path="/home")
    critical = store.add_alert(
        "brute_force", "CRITICAL", "192.0.2.1", "failed alice", "T1110", "Brute Force",
        evidence=[{"raw_log": "failed alice"}], affected_users=["alice"],
    )
    high = store.add_alert("web_attack", "HIGH", "192.0.2.2", "probe", "T1190", "Exploit")
    resolved = store.add_alert("resolved", "CRITICAL", "192.0.2.3", "resolved", "T1110", "Brute Force")
    store.resolve_alert(resolved["id"])
    incident = correlate_alerts([critical])[0]
    correlate_alerts([high])
    closed = store.create_incident({
        "id": "INC-CLOSED", "status": "Resolved", "title": "Closed",
        "severity": "HIGH", "risk_score": 0,
    })

    stats = client.get("/api/stats").json()
    for kind, stat in [
        ("events", "total_logs"), ("findings", "total_alerts"),
        ("critical", "critical_alerts"), ("incidents", "open_incidents"),
    ]:
        page = client.get("/api/dashboard/records", params={"kind": kind, "limit": 1}).json()
        assert page["total"] == stats[stat]
        assert len(page["items"]) == 1
        assert len(client.get("/api/dashboard/records", params={
            "kind": kind, "limit": 1, "offset": page["total"],
        }).json()["items"]) == 0

    ssh = client.get("/api/dashboard/records", params={"kind": "events", "source": "ssh_login"}).json()
    assert [item["username"] for item in ssh["items"]] == ["alice"]
    findings = client.get("/api/dashboard/records", params={"kind": "findings", "search": "alice"}).json()
    assert findings["items"][0]["id"] == critical["id"]
    assert findings["items"][0]["incident_id"] == incident["id"]
    assert findings["items"][0]["evidence"][0]["raw_log"] == "failed alice"
    critical_page = client.get("/api/dashboard/records", params={"kind": "critical"}).json()
    assert [item["id"] for item in critical_page["items"]] == [critical["id"]]
    incidents = client.get("/api/dashboard/records", params={"kind": "incidents"}).json()
    assert closed["id"] not in [item["id"] for item in incidents["items"]]
    pages = [
        client.get("/api/dashboard/records", params={
            "kind": "events", "limit": 1, "offset": offset,
        }).json()["items"][0]["id"]
        for offset in (0, 1)
    ]
    assert len(set(pages)) == 2
    assert client.get("/api/dashboard/records", params={
        "kind": "findings", "severity": "HIGH",
    }).json()["items"][0]["id"] == high["id"]
    assert client.get("/api/dashboard/records", params={
        "kind": "incidents", "status": "Investigating",
    }).json()["total"] == 0
