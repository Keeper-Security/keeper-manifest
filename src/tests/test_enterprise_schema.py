"""keeper-enterprise.v1 offline schema, graph, diff, and plan tests."""

from __future__ import annotations

import json
from typing import Any

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.enterprise_graph import build_enterprise_graph, enterprise_apply_order
from keeper_manifest.core.errors import RefError, SchemaError
from keeper_manifest.core.manifest import load_declarative_manifest_string
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.models_enterprise import EnterpriseManifestV1, load_enterprise_manifest
from keeper_manifest.core.planner import build_plan
from keeper_manifest.core.schema import validate_manifest


def _with_owned_markers(
    snapshot: dict[str, Any], *, manifest_name: str = "keeper-enterprise"
) -> dict[str, Any]:
    block_to_rt = {
        "nodes": "enterprise_node",
        "users": "enterprise_user",
        "roles": "enterprise_role",
        "teams": "enterprise_team",
        "enforcements": "enterprise_enforcement",
        "aliases": "enterprise_alias",
    }
    for block, rt in block_to_rt.items():
        for row in snapshot.get(block) or []:
            row["marker"] = encode_marker(
                uid_ref=str(row["uid_ref"]),
                manifest=manifest_name,
                resource_type=rt,
            )
    return snapshot


def _minimal_doc() -> dict[str, Any]:
    return {
        "schema": "keeper-enterprise.v1",
        "nodes": [{"uid_ref": "node.root", "name": "Root"}],
        "users": [
            {
                "uid_ref": "user.alice",
                "email": "alice@example.com",
                "node_uid_ref": "keeper-enterprise:nodes:node.root",
            }
        ],
    }


def _full_doc() -> dict[str, Any]:
    return {
        "schema": "keeper-enterprise.v1",
        "nodes": [
            {"uid_ref": "node.root", "name": "Root"},
            {
                "uid_ref": "node.eng",
                "name": "Engineering",
                "parent_uid_ref": "keeper-enterprise:nodes:node.root",
                "isolated": False,
                "invite_email": "enterprise-admin@example.com",
            },
        ],
        "users": [
            {
                "uid_ref": "user.alice",
                "email": "alice@example.com",
                "name": "Alice Example",
                "node_uid_ref": "keeper-enterprise:nodes:node.eng",
                "status": "active",
                "job_title": "Platform Engineer",
                "role_uid_refs": ["keeper-enterprise:roles:role.platform"],
                "team_uid_refs": ["keeper-enterprise:teams:team.platform"],
                "aliases": ["alice.alt@example.com"],
                "hide_shared_folders": False,
                "expire_master_password": False,
                "disable_2fa": False,
                "lock_status": "unlocked",
                "pending_approval": False,
            },
            {
                "uid_ref": "user.bob",
                "email": "bob@example.com",
                "node_uid_ref": "keeper-enterprise:nodes:node.eng",
            },
        ],
        "roles": [
            {
                "uid_ref": "role.platform",
                "name": "Platform Admin",
                "node_uid_ref": "keeper-enterprise:nodes:node.eng",
                "user_uid_refs": ["keeper-enterprise:users:user.alice"],
                "team_uid_refs": ["keeper-enterprise:teams:team.platform"],
                "managed_node_uid_refs": ["keeper-enterprise:nodes:node.eng"],
                "privileges": ["manage_users"],
                "enforcements": {"require_two_factor": True},
                "cascade_node_management": True,
                "visible_below": True,
                "new_user_inherit": False,
                "manage_nodes": True,
            }
        ],
        "teams": [
            {
                "uid_ref": "team.platform",
                "name": "Platform",
                "node_uid_ref": "keeper-enterprise:nodes:node.eng",
                "role_uid_refs": ["keeper-enterprise:roles:role.platform"],
                "user_uid_refs": [
                    "keeper-enterprise:users:user.alice",
                    "keeper-enterprise:users:user.bob",
                ],
                "hide_shared_folders": False,
                "approve": True,
                "restrict_edit": True,
                "restrict_share": False,
                "restrict_view": False,
            }
        ],
        "enforcements": [
            {
                "uid_ref": "enforce.2fa",
                "role_uid_ref": "keeper-enterprise:roles:role.platform",
                "key": "require_two_factor",
                "value": True,
            }
        ],
        "aliases": [
            {
                "uid_ref": "alias.alice",
                "user_uid_ref": "keeper-enterprise:users:user.alice",
                "email": "a.example@example.com",
            }
        ],
    }


def _manifest(document: dict[str, Any] | None = None) -> EnterpriseManifestV1:
    return load_enterprise_manifest(document or _full_doc())


def test_enterprise_v1_validate_minimal() -> None:
    assert validate_manifest(_minimal_doc()) == "keeper-enterprise.v1"


def test_enterprise_v1_validate_full() -> None:
    assert validate_manifest(_full_doc()) == "keeper-enterprise.v1"


def test_enterprise_v1_invalid_missing_required_field() -> None:
    document = _minimal_doc()
    del document["users"][0]["email"]

    with pytest.raises(SchemaError) as exc:
        validate_manifest(document)

    assert exc.value.context["location"] == "users/0"
    assert "email" in exc.value.reason


def test_enterprise_v1_rejects_bad_uid_ref_pattern() -> None:
    document = _minimal_doc()
    document["nodes"][0]["uid_ref"] = "_bad"

    with pytest.raises(SchemaError) as exc:
        validate_manifest(document)

    reason = exc.value.reason
    assert (
        "does not match" in reason
        or "not valid under any of the given schemas" in reason
        or "failed oneOf validation" in reason
    )


def test_enterprise_v1_rejects_unknown_top_level_field() -> None:
    document = _minimal_doc()
    document["unknown_future_slice_field"] = []

    with pytest.raises(SchemaError) as exc:
        validate_manifest(document)

    assert "additionalProperties" in exc.value.reason


def test_enterprise_manifest_loader_returns_typed_model() -> None:
    loaded = load_declarative_manifest_string(json.dumps(_minimal_doc()), suffix=".json")

    assert isinstance(loaded, EnterpriseManifestV1)
    assert loaded.users[0].email == "alice@example.com"


def test_enterprise_manifest_roundtrip() -> None:
    manifest = _manifest()
    dumped = manifest.model_dump(mode="json", exclude_none=True, by_alias=True)
    loaded = load_declarative_manifest_string(json.dumps(dumped), suffix=".json")

    assert isinstance(loaded, EnterpriseManifestV1)
    assert loaded.model_dump(mode="json", exclude_none=True, by_alias=True) == dumped


def test_enterprise_graph_builds_node_hierarchy() -> None:
    graph = build_enterprise_graph(_manifest())

    assert graph.has_edge("node.eng", "node.root")
    assert graph.nodes["node.root"]["kind"] == "enterprise_node"


def test_enterprise_graph_wires_team_role_user_refs() -> None:
    graph = build_enterprise_graph(_manifest())

    assert graph.has_edge("team.platform", "role.platform")
    assert graph.has_edge("role.platform", "user.alice")
    assert graph.has_edge("team.platform", "user.bob")


def test_enterprise_graph_rejects_unknown_reference() -> None:
    document = _full_doc()
    document["teams"][0]["role_uid_refs"] = ["keeper-enterprise:roles:role.missing"]
    manifest = _manifest(document)

    with pytest.raises(RefError) as exc:
        build_enterprise_graph(manifest)

    assert "unknown uid_ref" in exc.value.reason


def test_enterprise_graph_rejects_duplicate_uid_refs() -> None:
    document = _full_doc()
    document["aliases"][0]["uid_ref"] = "user.alice"

    with pytest.raises(SchemaError) as exc:
        load_enterprise_manifest(document)

    assert "duplicate uid_ref" in exc.value.reason


def test_enterprise_apply_order_places_dependencies_first() -> None:
    order = enterprise_apply_order(_manifest())

    assert order.index("node.root") < order.index("node.eng")
    assert order.index("user.alice") < order.index("role.platform")
    assert order.index("role.platform") < order.index("team.platform")


def test_enterprise_diff_creates_all_objects_when_live_empty() -> None:
    changes = compute_enterprise_diff(_manifest(), {})

    assert {change.kind for change in changes} == {ChangeKind.CREATE}
    assert len(changes) == 8


def test_enterprise_diff_noops_matching_snapshot() -> None:
    manifest = _manifest()
    live = _with_owned_markers(manifest.model_dump(mode="python", exclude_none=True, by_alias=True))

    changes = compute_enterprise_diff(manifest, live)

    assert {change.kind for change in changes} == {ChangeKind.NOOP}


def test_enterprise_diff_detects_user_role_change() -> None:
    desired = _manifest()
    live = _with_owned_markers(desired.model_dump(mode="python", exclude_none=True, by_alias=True))
    live["roles"][0]["user_uid_refs"] = []

    changes = compute_enterprise_diff(desired, live)
    role_change = next(change for change in changes if change.uid_ref == "role.platform")

    assert role_change.kind is ChangeKind.UPDATE
    assert role_change.before == {"user_uid_refs": []}
    assert role_change.after == {
        "user_uid_refs": ["keeper-enterprise:users:user.alice"],
    }


def test_enterprise_diff_detects_team_membership_change() -> None:
    desired = _manifest()
    live = _with_owned_markers(desired.model_dump(mode="python", exclude_none=True, by_alias=True))
    live["teams"][0]["user_uid_refs"] = ["keeper-enterprise:users:user.alice"]

    changes = compute_enterprise_diff(desired, live)
    team_change = next(change for change in changes if change.uid_ref == "team.platform")

    assert team_change.kind is ChangeKind.UPDATE
    assert team_change.before == {
        "user_uid_refs": ["keeper-enterprise:users:user.alice"],
    }
    assert team_change.after == {
        "user_uid_refs": [
            "keeper-enterprise:users:user.alice",
            "keeper-enterprise:users:user.bob",
        ],
    }


def test_enterprise_diff_skips_unmanaged_live_objects_without_allow_delete() -> None:
    changes = compute_enterprise_diff(_manifest(_minimal_doc()), _full_doc())
    skipped = [change for change in changes if change.kind is ChangeKind.SKIP]

    assert {change.uid_ref for change in skipped} == {
        "node.eng",
        "role.platform",
        "team.platform",
        "enforce.2fa",
        "alias.alice",
        "user.bob",
    }


def test_enterprise_plan_uses_graph_order() -> None:
    manifest = _manifest()
    plan = build_plan(
        "enterprise",
        compute_enterprise_diff(manifest, {}),
        enterprise_apply_order(manifest),
    )

    ordered = [change.uid_ref for change in plan.ordered()]
    assert ordered.index("node.root") < ordered.index("node.eng")
    assert ordered.index("role.platform") < ordered.index("team.platform")


# ---------------------------------------------------------------------------
# Enforcement model - self-reference validator (Bug-47 pattern)
# ---------------------------------------------------------------------------


def test_enforcement_self_reference_rejected() -> None:
    """Enforcement whose value == role_uid_ref must be rejected at load time.

    Mirrors legacy migration Bug-47: a require_account_share enforcement pointing a
    role at itself creates a circular dependency when enterprise apply is wired.
    """
    doc = _full_doc()
    doc["enforcements"] = [
        {
            "uid_ref": "enforce.self",
            "role_uid_ref": "keeper-enterprise:roles:role.platform",
            "key": "require_account_share",
            "value": "keeper-enterprise:roles:role.platform",  # self-reference
        }
    ]
    with pytest.raises((SchemaError, Exception)) as exc:
        load_enterprise_manifest(doc)

    assert "self-reference" in str(exc.value).lower() or "circular" in str(exc.value).lower()


def test_enforcement_cross_ref_passes_validation() -> None:
    """An enforcement value pointing to a DIFFERENT role must pass validation."""
    doc = _full_doc()
    doc["roles"].append(
        {
            "uid_ref": "role.secondary",
            "name": "Secondary Role",
            "node_uid_ref": "keeper-enterprise:nodes:node.eng",
        }
    )
    doc["enforcements"] = [
        {
            "uid_ref": "enforce.cross",
            "role_uid_ref": "keeper-enterprise:roles:role.platform",
            "key": "require_account_share",
            "value": "keeper-enterprise:roles:role.secondary",  # different role - fine
        }
    ]
    manifest = load_enterprise_manifest(doc)
    assert any(e.uid_ref == "enforce.cross" for e in manifest.enforcements)


def test_enforcement_non_ref_value_passes_validation() -> None:
    """A scalar enforcement value (bool, int, string) must always pass."""
    doc = _full_doc()
    doc["enforcements"] = [
        {
            "uid_ref": "enforce.timer",
            "role_uid_ref": "keeper-enterprise:roles:role.platform",
            "key": "logout_timer_minutes",
            "value": 30,
        }
    ]
    manifest = load_enterprise_manifest(doc)
    assert manifest.enforcements[0].value == 30
