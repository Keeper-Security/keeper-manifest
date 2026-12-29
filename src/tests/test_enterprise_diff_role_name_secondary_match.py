"""enterprise_role secondary name-match in ``compute_enterprise_diff``.

When a manifest declares roles with symbolic uid_refs (e.g. ``platform-engineer``)
but the live tenant carries synthetic ``role.<keeper_uid>`` uid_refs for the
same roles, the diff engine would previously produce spurious CREATE rows on
every re-plan - even though the roles already exist in the tenant.

This is the same pattern as the user/email secondary match (Phase F) but for
roles, which are identified by ``name`` (case-insensitive) within the
enterprise.  The contract:

- If the desired role's uid_ref has no live counterpart, fall back to a
  case-insensitive ``name`` match among live roles.
- When exactly one live role matches by name, treat it as the live object
  (yields NOOP when payloads are equivalent, UPDATE when they differ).
- When multiple live roles share the same name (tenant anomaly), surface a
  CONFLICT rather than a silent merge.
- When both uid_ref AND name would match *different* live rows, that is also
  a CONFLICT (identity ambiguity).

Surfaced by live Phase 4 lab verification apply: ``01-msp-roles.yaml`` used
``platform-engineer`` and ``auditor`` as uid_refs.  After apply, Commander
persisted them as ``role.1403011196780560`` and ``role.1403011196780561``.
Every subsequent ``plan`` showed ``create=2`` because the name-secondary match
was absent, causing the re-apply to duplicate roles in the live tenant.
"""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.models_enterprise import EnterpriseManifestV1

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _manifest(roles: list[dict[str, Any]]) -> EnterpriseManifestV1:
    return EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "msp-root", "name": "Acme Demo Martin MSPlab", "external": True}],
            "roles": roles,
        }
    )


def _live(roles: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "nodes": [
            {
                "uid_ref": "node.1403011196780546",
                "keeper_uid": "1403011196780546",
                "name": "Acme Demo Martin MSPlab",
            }
        ],
        "roles": roles,
        "users": [],
        "teams": [],
    }


_LIVE_PLATFORM_ENGINEER = {
    "uid_ref": "role.1403011196780560",
    "keeper_uid": "1403011196780560",
    "name": "Platform Engineer",
    "node_uid_ref": "keeper-enterprise:nodes:node.1403011196780546",
    "visible_below": False,
    "new_user_inherit": False,
    "manage_nodes": False,
    "marker": encode_marker(
        uid_ref="role.1403011196780560",
        manifest="keeper-enterprise",
        resource_type="enterprise_role",
    ),
}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_role_name_secondary_match_yields_noop_or_update_when_payloads_semantically_equal() -> None:
    """Manifest role ``platform-engineer`` matches live ``role.1403011196780560``
    by name.  The diff produces NOOP or UPDATE - but critically NOT CREATE.

    In practice, the ``node_uid_ref`` in the desired payload uses the manifest's
    symbolic uid_ref (``msp-root``), while the live payload carries the synthetic
    ``node.1403011196780546``.  ``_field_delta`` sees them as textually different
    and emits UPDATE for that field.  That is correct behavior - the diff cannot
    resolve cross-references without the full node graph.  The key contract here
    is that the change is *not* a CREATE (which would cause duplicate role creation
    on every apply).
    """
    manifest = _manifest(
        [
            {
                "uid_ref": "platform-engineer",
                "name": "Platform Engineer",
                "node_uid_ref": "keeper-enterprise:nodes:msp-root",
                "visible_below": False,
                "new_user_inherit": False,
            }
        ]
    )
    live = _live([_LIVE_PLATFORM_ENGINEER])
    changes = compute_enterprise_diff(manifest, live)
    role_changes = [c for c in changes if c.resource_type == "enterprise_role"]
    assert role_changes, "expected at least one role change"
    assert all(c.kind is not ChangeKind.CREATE for c in role_changes), (
        f"expected NOOP or UPDATE for name-matched role; got CREATE: "
        f"{[(c.uid_ref, c.kind) for c in role_changes]}"
    )


def test_role_name_secondary_match_yields_update_when_payloads_differ() -> None:
    """Manifest role ``platform-engineer`` matches live ``role.1403011196780560``
    by name. If ``visible_below`` differs → UPDATE (not CREATE)."""
    manifest = _manifest(
        [
            {
                "uid_ref": "platform-engineer",
                "name": "Platform Engineer",
                "node_uid_ref": "keeper-enterprise:nodes:msp-root",
                "visible_below": True,  # differs from live (False)
                "new_user_inherit": False,
            }
        ]
    )
    live = _live([_LIVE_PLATFORM_ENGINEER])
    changes = compute_enterprise_diff(manifest, live)
    role_changes = [
        c
        for c in changes
        if c.resource_type == "enterprise_role" and c.uid_ref == "platform-engineer"
    ]
    assert role_changes, "expected a change for uid_ref platform-engineer"
    assert role_changes[0].kind is ChangeKind.UPDATE, (
        f"expected UPDATE for differing payload; got {role_changes[0].kind}"
    )


def test_role_name_secondary_match_uses_live_keeper_uid() -> None:
    """After name-secondary match, the resulting change must carry the live
    role's ``keeper_uid`` so downstream apply / render can use the numeric ID."""
    manifest = _manifest(
        [
            {
                "uid_ref": "platform-engineer",
                "name": "Platform Engineer",
                "node_uid_ref": "keeper-enterprise:nodes:msp-root",
            }
        ]
    )
    live = _live([_LIVE_PLATFORM_ENGINEER])
    changes = compute_enterprise_diff(manifest, live)
    role_changes = [c for c in changes if c.resource_type == "enterprise_role"]
    assert role_changes
    matched = role_changes[0]
    assert matched.keeper_uid == "1403011196780560", (
        f"expected live keeper_uid on name-matched change; got {matched.keeper_uid!r}"
    )


def test_duplicate_live_role_names_yield_conflict() -> None:
    """Two live roles with the same name → CONFLICT (tenant anomaly; operator
    must resolve before re-running)."""
    manifest = _manifest(
        [
            {
                "uid_ref": "platform-engineer",
                "name": "Platform Engineer",
                "node_uid_ref": "keeper-enterprise:nodes:msp-root",
            }
        ]
    )
    live_dupe_a = {**_LIVE_PLATFORM_ENGINEER, "uid_ref": "role.111", "keeper_uid": "111"}
    live_dupe_b = {**_LIVE_PLATFORM_ENGINEER, "uid_ref": "role.222", "keeper_uid": "222"}
    live = _live([live_dupe_a, live_dupe_b])
    changes = compute_enterprise_diff(manifest, live)
    role_changes = [c for c in changes if c.resource_type == "enterprise_role"]
    assert any(c.kind is ChangeKind.CONFLICT for c in role_changes), (
        f"expected CONFLICT for duplicate live role names; got {[(c.uid_ref, c.kind) for c in role_changes]}"
    )


def test_uid_and_name_match_different_rows_yields_conflict() -> None:
    """Manifest role uid_ref matches live row A, but manifest name matches
    different live row B → CONFLICT (identity ambiguity)."""
    manifest = _manifest(
        [
            {
                "uid_ref": "role.111",  # matches live A
                "name": "Platform Engineer",  # but name matches live B
                "node_uid_ref": "keeper-enterprise:nodes:msp-root",
            }
        ]
    )
    live_a = {
        **_LIVE_PLATFORM_ENGINEER,
        "uid_ref": "role.111",
        "keeper_uid": "111",
        "name": "Other Role",
    }
    live_b = {
        **_LIVE_PLATFORM_ENGINEER,
        "uid_ref": "role.222",
        "keeper_uid": "222",
    }  # name = "Platform Engineer"
    live = _live([live_a, live_b])
    changes = compute_enterprise_diff(manifest, live)
    role_changes = [c for c in changes if c.resource_type == "enterprise_role"]
    assert any(c.kind is ChangeKind.CONFLICT for c in role_changes), (
        f"expected CONFLICT for uid/name identity ambiguity; got {[(c.uid_ref, c.kind) for c in role_changes]}"
    )


def test_no_false_create_after_role_apply() -> None:
    """Full regression for Phase 4 lab verification: two roles applied with symbolic
    uid_refs must NOT produce CREATE on re-plan (even if node_uid_ref cross-ref
    mismatch causes UPDATE rather than NOOP - both are acceptable outcomes that
    avoid duplicate-role creation on re-apply).

    Surfaced by live lab verification: ``01-msp-roles.yaml`` used uid_refs
    ``platform-engineer`` and ``auditor``; Commander persisted them as
    ``role.1403011196780560`` and ``role.1403011196780561``; subsequent
    re-plans showed ``create=2`` causing duplicate roles on re-apply.
    """
    manifest = _manifest(
        [
            {
                "uid_ref": "platform-engineer",
                "name": "Platform Engineer",
                "node_uid_ref": "keeper-enterprise:nodes:msp-root",
            },
            {
                "uid_ref": "auditor",
                "name": "Auditor",
                "node_uid_ref": "keeper-enterprise:nodes:msp-root",
            },
        ]
    )
    live = _live(
        [
            _LIVE_PLATFORM_ENGINEER,
            {
                **_LIVE_PLATFORM_ENGINEER,
                "uid_ref": "role.1403011196780561",
                "keeper_uid": "1403011196780561",
                "name": "Auditor",
                "marker": encode_marker(
                    uid_ref="role.1403011196780561",
                    manifest="keeper-enterprise",
                    resource_type="enterprise_role",
                ),
            },
        ]
    )
    changes = compute_enterprise_diff(manifest, live)
    role_changes = [c for c in changes if c.resource_type == "enterprise_role"]
    kinds = {c.uid_ref: c.kind for c in role_changes}
    assert kinds.get("platform-engineer") is not ChangeKind.CREATE, (
        f"platform-engineer: must not be CREATE after apply; got {kinds.get('platform-engineer')}"
    )
    assert kinds.get("auditor") is not ChangeKind.CREATE, (
        f"auditor: must not be CREATE after apply; got {kinds.get('auditor')}"
    )
