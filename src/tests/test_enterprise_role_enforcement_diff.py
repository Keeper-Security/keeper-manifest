"""Enterprise role enforcement diff normalization."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.models_enterprise import EnterpriseManifestV1


def _manifest(role_enforcements: dict[str, Any] | None = None) -> EnterpriseManifestV1:
    role: dict[str, Any] = {
        "uid_ref": "role.security",
        "name": "Security",
        "node_uid_ref": "keeper-enterprise:nodes:node.root",
    }
    if role_enforcements is not None:
        role["enforcements"] = role_enforcements
    return EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "node.root", "name": "Root"}],
            "roles": [role],
        }
    )


def _live(role_enforcements: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "keeper-enterprise.v1",
        "nodes": [
            {
                "uid_ref": "node.root",
                "name": "Root",
                "marker": encode_marker(
                    uid_ref="node.root",
                    manifest="keeper-enterprise",
                    resource_type="enterprise_node",
                ),
            }
        ],
        "users": [],
        "roles": [
            {
                "uid_ref": "role.security",
                "name": "Security",
                "node_uid_ref": "keeper-enterprise:nodes:node.root",
                "enforcements": role_enforcements,
                "marker": encode_marker(
                    uid_ref="role.security",
                    manifest="keeper-enterprise",
                    resource_type="enterprise_role",
                ),
            }
        ],
        "teams": [],
        "enforcements": [],
        "aliases": [],
    }


def _role_change(manifest: EnterpriseManifestV1, live: dict[str, Any]):
    changes = compute_enterprise_diff(manifest, live)
    return next(change for change in changes if change.uid_ref == "role.security")


def test_enterprise_role_enforcement_false_live_absent_manifest_is_noop() -> None:
    role_change = _role_change(_manifest(), _live({"restrict_ip": False}))

    assert role_change.kind is ChangeKind.NOOP


def test_enterprise_role_enforcement_true_live_true_manifest_is_noop() -> None:
    role_change = _role_change(
        _manifest({"restrict_ip": True}),
        _live({"restrict_ip": True}),
    )

    assert role_change.kind is ChangeKind.NOOP


def test_enterprise_role_enforcement_false_live_true_manifest_is_update() -> None:
    role_change = _role_change(
        _manifest({"restrict_ip": True}),
        _live({"restrict_ip": False}),
    )

    assert role_change.kind is ChangeKind.UPDATE
    assert role_change.before == {"enforcements": {"restrict_ip": False}}
    assert role_change.after == {"enforcements": {"restrict_ip": True}}


def test_enterprise_role_enforcement_non_bool_value_still_updates() -> None:
    role_change = _role_change(
        _manifest({"restrict_ip": "192.0.2.10"}),
        _live({"restrict_ip": False}),
    )

    assert role_change.kind is ChangeKind.UPDATE
    assert role_change.before == {"enforcements": {"restrict_ip": False}}
    assert role_change.after == {"enforcements": {"restrict_ip": "192.0.2.10"}}
