"""Unit tests for tree --format=json share ACL parsing (release-branch surface)."""

from __future__ import annotations

from typing import Any

from keeper_manifest.providers.tree_share_discovery import (
    acl_from_tree_share_node,
    build_acl_index_from_tree_json,
    normalize_nsf_get_team_permissions,
    parse_tree_json_payload,
)

SAMPLE_TREE: dict[str, Any] = {
    "tree": {
        "name": "My Vault",
        "path": "/",
        "kind": "folder",
        "children": [
            {
                "name": "SF Classic",
                "path": "/SF Classic",
                "uid": "SFUIDCLASSIC0000000001",
                "kind": "shared_folder",
                "share_permissions": {
                    "user_permissions": ["MU", "MR"],
                    "record_permissions": ["CE"],
                    "users": [
                        {"email": "alice@example.com", "permissions": ["MU", "MR"]},
                        {"email": "bob@example.com", "permissions": ["RO"]},
                    ],
                    "teams": [
                        {
                            "name": "Ops",
                            "uid": "TEAMUID00000000000001",
                            "permissions": ["MR"],
                        }
                    ],
                },
            },
            {
                "name": "NSF One",
                "path": "/NSF One",
                "uid": "NSFUID0000000000000001",
                "kind": "nested_share_folder",
                "share_permissions": {
                    "users": [
                        {"email": "owner@example.com", "permissions": ["OW"]},
                        {"email": "viewer@example.com", "permissions": ["VW"]},
                    ],
                    "teams": [
                        {"name": "Sec", "uid": "TEAMUID00000000000002", "permissions": ["SM"]}
                    ],
                },
            },
        ],
    },
    "share_permissions_key": {"classic": {"RO": "Read-Only"}},
}


def test_parse_tree_json_single_and_multi() -> None:
    assert "tree" in parse_tree_json_payload(SAMPLE_TREE)
    multi = {"trees": [SAMPLE_TREE]}
    assert parse_tree_json_payload(multi)["tree"]["name"] == "My Vault"


def test_build_acl_index_classic_and_nsf() -> None:
    index = build_acl_index_from_tree_json(SAMPLE_TREE)
    assert set(index) == {"SFUIDCLASSIC0000000001", "NSFUID0000000000000001"}

    classic = index["SFUIDCLASSIC0000000001"]
    assert classic["source"] == "tree --format=json"
    alice = next(u for u in classic["users"] if u["user_email"] == "alice@example.com")
    assert alice["manage_records"] is True
    assert alice["manage_users"] is True
    bob = next(u for u in classic["users"] if u["user_email"] == "bob@example.com")
    assert bob["manage_records"] is False
    assert classic["default"]["can_edit"] is True
    team = classic["teams"][0]
    assert team["team_uid"] == "TEAMUID00000000000001"
    assert team["manage_records"] is True

    nsf = index["NSFUID0000000000000001"]
    owner = next(u for u in nsf["users"] if u["user_email"] == "owner@example.com")
    assert owner["manage_users"] is True
    assert "OW" in owner["nsf_permissions"]


def test_acl_from_empty_share_permissions() -> None:
    acl = acl_from_tree_share_node({"kind": "shared_folder", "uid": "x"})
    assert acl["users"] == []
    assert acl["teams"] == []


def test_normalize_nsf_get_team_permissions_prefers_uid_and_name() -> None:
    rows = normalize_nsf_get_team_permissions(
        [
            {"team_uid": "T1", "name": "Alpha", "manage_records": True},
            {"uid": "T2", "team_name": "Beta"},
            {"name": ""},
        ]
    )
    assert rows[0] == {
        "team_uid": "T1",
        "name": "Alpha",
        "manage_records": True,
        "manage_users": False,
    }
    assert rows[1]["team_uid"] == "T2"
    assert rows[1]["name"] == "Beta"
    assert len(rows) == 2
