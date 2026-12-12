import sqlite3

import pytest

from database import store
from detections.sigma_directory import read_sigma_directory
from detections.sigma_yaml import UnsupportedYaml, load_rule_yaml


def test_safe_yaml_rejects_hostile_documents():
    billion_laughs = (
        b'a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]\n'
        b'b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\n'
        b'c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]\n'
        b'd: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]\n'
    )
    cases = [
        (billion_laughs, "anchors and aliases"),
        (b"a: !custom value\n", "tags"),
        (b"a: " + b"[" * 11 + b"x" + b"]" * 11, "nesting"),
        (b"a:\n" + b"- x\n" * 10001, "10,000 nodes"),
        (b"x" * (64 * 1024 + 1), "64 KiB"),
        (b"a: 1\na: 2\n", "Duplicate YAML key"),
        (b"a: 1\n---\nb: 2\n", "Multiple YAML documents"),
    ]
    for data, reason in cases:
        with pytest.raises(UnsupportedYaml, match=reason):
            load_rule_yaml(data)
    assert load_rule_yaml(b"selection:\n  User|contains: admin\n") == {
        "selection": {"User|contains": "admin"},
    }


def test_directory_rejects_symlinks_and_oversized_files(tmp_path):
    root = tmp_path / "rules"
    root.mkdir()
    (root / "valid.yml").write_text("title: Example\n")
    (root / "huge.yaml").write_bytes(b"x" * (64 * 1024 + 1))
    (root / "link.yml").symlink_to(root / "valid.yml")
    (root / "nested").mkdir()
    (root / "nested" / "also.yaml").write_text("title: Nested\n")
    documents, unsupported = read_sigma_directory(root)
    assert {item["path"] for item in documents} == {"valid.yml", "nested/also.yaml"}
    reasons = {item["path"]: item["reason"] for item in unsupported}
    assert "64 KiB" in reasons["huge.yaml"]
    assert "Symlinks" in reasons["link.yml"]


def test_directory_rejects_more_than_500_rule_files(tmp_path):
    for index in range(501):
        (tmp_path / f"{index}.yml").write_text("title: Example\n")
    with pytest.raises(ValueError, match="500 rule files"):
        read_sigma_directory(tmp_path)


def test_alert_metadata_is_additive_and_ml_invariants_remain(isolated_store):
    builtin = store.add_alert("test", "LOW", "192.0.2.1", "test", "", "")
    assert builtin["rule_origin"] == "builtin"
    assert builtin["external_rule_id"] is None
    assert builtin["external_rule_tags"] is None
    sigma = store.add_alert(
        "sigma-test", "HIGH", "192.0.2.2", "test", "", "",
        rule_origin="sigma", external_rule_id="test-id",
        external_rule_tags=["attack.t1110"],
    )
    assert sigma["detection_source"] == "rule"
    assert store.get_alert(sigma["id"])["external_rule_tags"] == ["attack.t1110"]
    with pytest.raises(ValueError, match="ML alerts"):
        store.add_alert("ml_anomaly", "HIGH", "192.0.2.3", "test", "", "", detection_source="ml")
    with pytest.raises(ValueError, match="Sigma alerts"):
        store.add_alert("ml_anomaly", "LOW", "192.0.2.3", "test", "", "",
                        detection_source="ml", rule_origin="sigma", external_rule_id="id")
    with pytest.raises(ValueError, match="metadata"):
        store.add_alert("sigma-test", "LOW", "192.0.2.3", "test", "", "",
                        rule_origin="sigma", external_rule_id="id",
                        external_rule_tags=["attack.t1110"] * 65)
    with pytest.raises(ValueError, match="not verified"):
        store.add_alert("sigma-test", "LOW", "192.0.2.3", "test", "T1110", "",
                        rule_origin="sigma", external_rule_id="id", external_rule_tags=[])


def test_existing_alert_rows_receive_builtin_origin(isolated_store):
    builtin = store.add_alert("test", "LOW", "192.0.2.1", "test", "", "")
    with sqlite3.connect(store.DB_PATH) as conn:
        for column in ("rule_origin", "external_rule_id", "external_rule_tags"):
            conn.execute(f"ALTER TABLE alerts DROP COLUMN {column}")
    store._initialized_paths.discard(store.DB_PATH)
    migrated = store.get_alert(builtin["id"])
    assert migrated["rule_origin"] == "builtin"
    assert migrated["external_rule_id"] is None
    assert migrated["external_rule_tags"] is None
    with sqlite3.connect(store.DB_PATH) as conn:
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
