import pytest
from fastapi.testclient import TestClient

from database import store
from app import app, require_auth


@pytest.fixture
def isolated_store(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DB_PATH", str(tmp_path / "sentinel.sqlite3"))
    monkeypatch.setattr(store, "JSON_PATH", str(tmp_path / "legacy.json"))
    monkeypatch.setattr("app._rate_hits", {})
    return tmp_path


@pytest.fixture
def client(isolated_store):
    app.dependency_overrides.clear()
    app.dependency_overrides[require_auth] = lambda: "test-analyst"
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()