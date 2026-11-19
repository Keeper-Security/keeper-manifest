"""Manifest inspection tool tests."""

from __future__ import annotations

import pytest
from helpers import call_tool


@pytest.fixture(autouse=True)
def _clear_workspace_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", raising=False)


def test_list_records_returns_redacted_summaries() -> None:
    payload = call_tool("keeper-manifest.list_records", {})
    assert payload["redacted"] is True
    assert [record["uid"] for record in payload["records"]] == ["rec.db.prod", "rec.api.deploy"]
    assert all(record["redacted"] is True for record in payload["records"])
    assert all("secret_value" not in record for record in payload["records"])
    assert payload["pagination"]["total_records"] == 2
    assert payload["pagination"]["limit"] == 50
    assert payload["pagination"]["offset"] == 0
    assert payload["pagination"]["has_more"] is False

    sliced_payload = call_tool("keeper-manifest.list_records", {"limit": 1, "offset": 0})
    assert len(sliced_payload["records"]) == 1
    assert sliced_payload["records"][0]["uid"] == "rec.db.prod"
    assert sliced_payload["pagination"]["has_more"] is True

    sliced_payload_2 = call_tool("keeper-manifest.list_records", {"limit": 1, "offset": 1})
    assert len(sliced_payload_2["records"]) == 1
    assert sliced_payload_2["records"][0]["uid"] == "rec.api.deploy"
    assert sliced_payload_2["pagination"]["has_more"] is False


def test_inspect_record_returns_principals_and_rotation() -> None:
    payload = call_tool("keeper-manifest.inspect_record", {"record_uid": "rec.db.prod"})
    assert payload["uid"] == "rec.db.prod"
    assert payload["rotation_settings"]["cadence_days"] == 30
    assert payload["principals"] == ["p.alice", "team.ops"]
    assert payload["redacted"] is True


def test_list_principals_can_filter_by_kind() -> None:
    payload = call_tool("keeper-manifest.list_principals", {"kind": "team"})
    assert payload["principals"] == [{"uid": "team.ops", "name": "Operations", "kind": "team", "grants_count": 2}]
    assert payload["pagination"]["total_principals"] == 1
    assert payload["pagination"]["limit"] == 50
    assert payload["pagination"]["offset"] == 0
    assert payload["pagination"]["has_more"] is False


def test_blast_radius_returns_graph() -> None:
    payload = call_tool("keeper-manifest.blast_radius", {"record_uid": "rec.db.prod"})
    assert payload["record"]["uid"] == "rec.db.prod"
    assert payload["downstream_principals"] == ["p.alice", "team.ops"]
    assert payload["downstream_records"] == ["rec.api.deploy"]
    assert payload["dependency_graph"]["edges"]


def test_list_records_inline_yaml(tmp_path, monkeypatch) -> None:
    """Test with an inline minimal PAM YAML string."""
    import yaml

    manifest = {
        "kind": "keeper-manifest-demo.v1",
        "principals": [{"uid": "p.test", "name": "Test User", "kind": "user"}],
        "records": [
            {
                "uid": "rec.test",
                "title": "Test Record",
                "kind": "credential",
                "scope": "lab",
                "last_rotated": "2026-01-01",
                "grants": {"users": ["p.test"]},
            }
        ],
    }
    manifest_path = tmp_path / "inline.yaml"
    manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MANIFEST", str(manifest_path))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")
    payload = call_tool("keeper-manifest.list_records", {})
    assert payload["redacted"] is True
    assert len(payload["records"]) == 1
    assert payload["records"][0]["uid"] == "rec.test"


def test_b2_07_declarative_uid_ref_and_keeper_uid_records_do_not_collapse(
    tmp_path,
    monkeypatch,
) -> None:
    """B2-07: keeper-vault.v1 records with uid_ref/keeper_uid must resolve distinct IDs across MCP tools."""
    import yaml

    manifest = {
        "schema": "keeper-vault.v1",
        "principals": [{"uid": "p.ops", "name": "Ops Engineer", "kind": "user"}],
        "records": [
            {
                "uid_ref": "db.primary",
                "title": "Primary DB",
                "type": "login",
                "grants": {"users": ["p.ops"]},
            },
            {
                "keeper_uid": "KeeperUidSecondary0001",
                "title": "Secondary API",
                "type": "login",
                "grants": {"users": ["p.ops"]},
            },
        ],
    }
    manifest_path = tmp_path / "vault.yaml"
    manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))

    listed = call_tool("keeper-manifest.list_records", {"manifest_path": str(manifest_path)})
    assert [r["uid"] for r in listed["records"]] == ["db.primary", "KeeperUidSecondary0001"]

    inspected_a = call_tool(
        "keeper-manifest.inspect_record",
        {"manifest_path": str(manifest_path), "record_uid": "db.primary"},
    )
    assert inspected_a["uid"] == "db.primary"
    assert inspected_a["title"] == "Primary DB"

    inspected_b = call_tool(
        "keeper-manifest.inspect_record",
        {"manifest_path": str(manifest_path), "record_uid": "KeeperUidSecondary0001"},
    )
    assert inspected_b["uid"] == "KeeperUidSecondary0001"
    assert inspected_b["title"] == "Secondary API"

    blast = call_tool(
        "keeper-manifest.blast_radius",
        {"manifest_path": str(manifest_path), "record_uid": "db.primary"},
    )
    assert blast["record"]["uid"] == "db.primary"

    rotated = call_tool(
        "keeper-manifest.propose_rotation",
        {
            "manifest_path": str(manifest_path),
            "record_uid": "KeeperUidSecondary0001",
            "reason": "scheduled",
        },
    )
    assert rotated["applied"] is False
    assert rotated["plan_object"]["record_uid"] == "KeeperUidSecondary0001"
