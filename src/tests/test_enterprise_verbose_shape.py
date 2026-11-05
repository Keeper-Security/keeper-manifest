"""Enterprise discover parser compatibility for verbose Commander JSON shapes."""

from __future__ import annotations

from typing import Any

from keeper_manifest.providers._commander.enterprise import (
    _enterprise_manifest_from_commander_rows,
    _enterprise_ref,
    _enterprise_string_list,
    _enterprise_uid_ref,
)


def _manifest_for_users(users: list[dict[str, Any]]) -> dict[str, Any]:
    return _enterprise_manifest_from_commander_rows(
        nodes=[
            {"node_id": 1, "name": "RootCo"},
            {"node_id": 2, "name": "Engineering", "parent_node": "RootCo"},
        ],
        users=users,
        roles=[],
        teams=[],
    )


def test_18_0_13_user_node_string_path_maps_to_node_uid_ref() -> None:
    manifest = _manifest_for_users(
        [{"user_id": 10, "email": "ada@example.com", "node": "RootCo\\Engineering"}]
    )

    assert manifest["users"][0]["node_uid_ref"] == _enterprise_ref(
        "nodes", _enterprise_uid_ref("node", 2)
    )


def test_18_1_user_node_object_prefers_existing_node_id() -> None:
    manifest = _manifest_for_users(
        [
            {
                "user_id": 10,
                "email": "ada@example.com",
                "node": {"node_id": 2, "node_name": "Engineering"},
            }
        ]
    )

    assert manifest["users"][0]["node_uid_ref"] == _enterprise_ref(
        "nodes", _enterprise_uid_ref("node", 2)
    )


def test_mixed_string_and_object_nodes_map_without_root_fallback() -> None:
    manifest = _manifest_for_users(
        [
            {"user_id": 10, "email": "ada@example.com", "node": "RootCo\\Engineering"},
            {
                "user_id": 11,
                "email": "grace@example.com",
                "node": {"node_id": 2, "node_name": "Engineering"},
            },
        ]
    )

    expected = _enterprise_ref("nodes", _enterprise_uid_ref("node", 2))
    assert [user["node_uid_ref"] for user in manifest["users"]] == [expected, expected]


def test_enterprise_string_list_accepts_strings_and_verbose_objects() -> None:
    assert _enterprise_string_list(["Admins", "Developers"]) == ["Admins", "Developers"]
    assert _enterprise_string_list(
        [
            {"team_uid": "T1", "team_name": "Admins"},
            {"role_id": 7, "role_name": "Rotation Managers"},
            {"name": "Named Value"},
            {"team_uid": "T2"},
            {"role_id": 8},
        ]
    ) == ["Admins", "Rotation Managers", "Named Value", "T2", "8"]
