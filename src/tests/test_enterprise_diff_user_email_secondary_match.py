"""Phase F: ``enterprise_user`` identity resolution by email as secondary key.

The diff engine matches ``enterprise_user`` rows by ``uid_ref`` first. When
that fails - e.g. a manifest declares a symbolic ``<mc-slug>-admin`` while
the live tenant carries a synthetic ``user.<keeper_uid>`` for the same
person - fall back to a case-insensitive ``email`` match. Identity collisions
between primary and secondary matches must surface as CONFLICT, not silent
merges. Roles, teams, nodes keep ``uid_ref``-only matching.

References:
- demo/msp-lab/evidence/24-commander-plan-acme-corp-roles-2026-05-14.json
  for the false-CREATE shape this work eliminates.
- keeper_manifest/core/enterprise_diff.py for the matching implementation.
"""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.models_enterprise import EnterpriseManifestV1, load_enterprise_manifest


def _manifest_doc(users: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema": "keeper-enterprise.v1",
        "nodes": [{"uid_ref": "acme-corp-root", "name": "Acme Corp", "external": True}],
        "roles": [
            {
                "uid_ref": "keeper-administrator",
                "name": "Keeper Administrator",
                "node_uid_ref": "keeper-enterprise:nodes:acme-corp-root",
                "external": True,
            }
        ],
        "users": users,
    }


def _manifest(users: list[dict[str, Any]]) -> EnterpriseManifestV1:
    return load_enterprise_manifest(_manifest_doc(users))


def _live_phase_f(users: list[dict[str, Any]]) -> dict[str, Any]:
    """Tenant snapshot shape with synthetic ``user.<keeper_uid>`` user rows."""
    return {
        "nodes": [
            {
                "uid_ref": "node.1413508096851970",
                "keeper_uid": "1413508096851970",
                "name": "acme-corp",
            }
        ],
        "users": users,
        "roles": [
            {
                "uid_ref": "role.1413508096851972",
                "keeper_uid": "1413508096851972",
                "name": "Keeper Administrator",
                "node_uid_ref": "keeper-enterprise:nodes:node.1413508096851970",
            }
        ],
    }


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_user_with_matching_email_but_different_uid_ref_treated_as_update_not_create() -> None:
    """The acme-corp false-CREATE scenario: symbolic uid_ref vs synthetic uid_ref.

    Manifest declares ``acme-corp-admin`` with the canonical admin email.
    Tenant returns a separate uid_ref ``user.1413508096851974`` whose email
    matches. Pre-fix: 1 CREATE + 1 SKIP. Post-fix: 1 UPDATE (or NOOP) keyed
    to the matched tenant row, no orphan SKIP.
    """
    manifest = _manifest(
        [
            {
                "uid_ref": "acme-corp-admin",
                "email": "admin+acme-corp-admin@acme.com",
                "status": "active",
                "role_uid_refs": ["keeper-enterprise:roles:keeper-administrator"],
            }
        ]
    )
    live = _live_phase_f(
        [
            {
                "uid_ref": "user.1413508096851974",
                "keeper_uid": "1413508096851974",
                "email": "admin+acme-corp-admin@acme.com",
                "name": "Acme Corp Admin",
                "node_uid_ref": "keeper-enterprise:nodes:node.1413508096851970",
                "status": "invited",
            }
        ]
    )

    changes = compute_enterprise_diff(manifest, live)
    user_changes = [change for change in changes if change.resource_type == "enterprise_user"]

    assert len(user_changes) == 1, (
        "expected exactly one user-row change (no orphan SKIP for the "
        f"email-matched tenant row), got {[c.kind for c in user_changes]}"
    )
    only = user_changes[0]
    assert only.kind is ChangeKind.UPDATE, (
        f"expected UPDATE for email-matched user, got {only.kind!r}"
    )
    assert only.uid_ref == "acme-corp-admin", (
        "matched change must carry the manifest's symbolic uid_ref"
    )
    assert only.keeper_uid == "1413508096851974", (
        "matched change must carry the live tenant's keeper_uid"
    )


def test_user_with_no_match_in_tenant_emits_create() -> None:
    """No primary or secondary match → CREATE (existing behaviour preserved)."""
    manifest = _manifest(
        [
            {
                "uid_ref": "fresh-admin",
                "email": "admin+fresh@acme.com",
            }
        ]
    )
    live = _live_phase_f(users=[])

    changes = compute_enterprise_diff(manifest, live)
    user_changes = [change for change in changes if change.resource_type == "enterprise_user"]

    assert len(user_changes) == 1
    assert user_changes[0].kind is ChangeKind.CREATE
    assert user_changes[0].uid_ref == "fresh-admin"


def test_user_with_uid_ref_primary_match_unchanged() -> None:
    """Backward compat: direct uid_ref match still produces NOOP/UPDATE as today."""
    manifest = _manifest(
        [
            {
                "uid_ref": "direct.admin",
                "email": "direct@acme.com",
            }
        ]
    )
    live = _live_phase_f(
        [
            {
                "uid_ref": "direct.admin",
                "keeper_uid": "1413508096851999",
                "email": "direct@acme.com",
                # ``status: active`` matches the EnterpriseUser model default,
                # so the live row is field-equal to the manifest and the diff
                # is a clean NOOP - exercises the no-drift primary-match path.
                "status": "active",
            }
        ]
    )

    changes = compute_enterprise_diff(manifest, live)
    user_changes = [change for change in changes if change.resource_type == "enterprise_user"]

    assert len(user_changes) == 1
    assert user_changes[0].kind is ChangeKind.NOOP
    assert user_changes[0].uid_ref == "direct.admin"
    assert user_changes[0].keeper_uid == "1413508096851999"


def test_user_email_match_case_insensitive() -> None:
    """Manifest email casing differs from tenant - still matches by email."""
    manifest = _manifest(
        [
            {
                "uid_ref": "acme-corp-admin",
                "email": "Admin+ACME-CORP-ADMIN@Acme.Com",
            }
        ]
    )
    live = _live_phase_f(
        [
            {
                "uid_ref": "user.1413508096851974",
                "keeper_uid": "1413508096851974",
                "email": "admin+acme-corp-admin@acme.com",
            }
        ]
    )

    changes = compute_enterprise_diff(manifest, live)
    user_changes = [change for change in changes if change.resource_type == "enterprise_user"]

    assert len(user_changes) == 1
    assert user_changes[0].kind in (ChangeKind.UPDATE, ChangeKind.NOOP), (
        f"email match must succeed regardless of casing; got {user_changes[0].kind!r}"
    )
    assert user_changes[0].keeper_uid == "1413508096851974"


def test_user_both_primary_and_secondary_match_different_rows_emits_conflict() -> None:
    """Ambiguous identity: manifest's uid_ref and email point at different tenant rows.

    This is a data-integrity red flag; emit CONFLICT rather than silently
    picking one side, so the operator can reconcile manually.
    """
    manifest = _manifest(
        [
            {
                "uid_ref": "X",
                "email": "a@b.com",
            }
        ]
    )
    live = _live_phase_f(
        [
            {
                "uid_ref": "X",
                "keeper_uid": "primary-row",
                "email": "other@b.com",
            },
            {
                "uid_ref": "Y",
                "keeper_uid": "secondary-row",
                "email": "a@b.com",
            },
        ]
    )

    changes = compute_enterprise_diff(manifest, live)
    user_changes = [change for change in changes if change.resource_type == "enterprise_user"]
    conflicts = [c for c in user_changes if c.kind is ChangeKind.CONFLICT]

    assert conflicts, (
        f"expected at least one CONFLICT row for ambiguous identity; "
        f"got kinds {[c.kind for c in user_changes]}"
    )
    conflict = conflicts[0]
    assert conflict.uid_ref == "X"
    assert conflict.reason and "ambig" in conflict.reason.lower(), (
        f"conflict reason must mention identity ambiguity; got {conflict.reason!r}"
    )


def test_user_email_match_consumes_tenant_row_for_subsequent_iterations() -> None:
    """First manifest user wins the email match; second falls back to CREATE.

    Two manifest users share an email (atypical but possible during a
    rename or while in-flight). The matching loop must be deterministic:
    process in declared order, mark matched live rows consumed, second
    user gets CREATE.
    """
    manifest = _manifest(
        [
            {
                "uid_ref": "first-claim",
                "email": "shared@acme.com",
            },
            {
                "uid_ref": "second-claim",
                "email": "shared@acme.com",
            },
        ]
    )
    live = _live_phase_f(
        [
            {
                "uid_ref": "user.99",
                "keeper_uid": "99",
                "email": "shared@acme.com",
            }
        ]
    )

    changes = compute_enterprise_diff(manifest, live)
    user_changes = [change for change in changes if change.resource_type == "enterprise_user"]
    by_uid = {c.uid_ref: c for c in user_changes}

    assert by_uid["first-claim"].kind in (ChangeKind.UPDATE, ChangeKind.NOOP), (
        f"first declared user should consume the tenant row; got {by_uid['first-claim'].kind!r}"
    )
    assert by_uid["first-claim"].keeper_uid == "99"
    assert by_uid["second-claim"].kind is ChangeKind.CREATE, (
        "second declared user has no remaining tenant row → CREATE; got "
        f"{by_uid['second-claim'].kind!r}"
    )
    assert by_uid["second-claim"].keeper_uid is None


def test_role_team_node_unchanged_by_email_logic() -> None:
    """Backward compat: roles / teams / nodes still match by uid_ref only.

    A role / team / node whose name happens to look like an email-shaped
    string must NOT pick up secondary matching. The diff engine must
    continue to emit CREATE when the uid_ref does not align with a live
    row, regardless of any text overlap.
    """
    doc = {
        "schema": "keeper-enterprise.v1",
        "nodes": [{"uid_ref": "manifest-node", "name": "shared@example.com"}],
        "roles": [
            {
                "uid_ref": "manifest-role",
                "name": "shared@example.com",
                "node_uid_ref": "keeper-enterprise:nodes:manifest-node",
            }
        ],
        "teams": [
            {
                "uid_ref": "manifest-team",
                "name": "shared@example.com",
                "node_uid_ref": "keeper-enterprise:nodes:manifest-node",
            }
        ],
    }
    manifest = load_enterprise_manifest(doc)
    live = {
        "nodes": [
            {
                "uid_ref": "live-node",
                "keeper_uid": "100",
                "name": "shared@example.com",
            }
        ],
        "roles": [
            {
                "uid_ref": "live-role",
                "keeper_uid": "101",
                "name": "shared@example.com",
                "node_uid_ref": "keeper-enterprise:nodes:live-node",
            }
        ],
        "teams": [
            {
                "uid_ref": "live-team",
                "keeper_uid": "102",
                "name": "shared@example.com",
                "node_uid_ref": "keeper-enterprise:nodes:live-node",
            }
        ],
    }

    changes = compute_enterprise_diff(manifest, live)
    by_resource = {
        rt: [c for c in changes if c.resource_type == rt]
        for rt in ("enterprise_node", "enterprise_role", "enterprise_team")
    }

    for resource_type, rows in by_resource.items():
        kinds = {c.kind for c in rows}
        if resource_type == "enterprise_role":
            # Roles now have secondary name-matching (Phase 5 gap-fix).
            # A manifest role whose uid_ref doesn't match any live uid_ref but
            # whose name does match a live role will yield UPDATE rather than
            # CREATE.  Nodes and teams retain uid_ref-only matching.
            assert ChangeKind.CREATE not in kinds or ChangeKind.UPDATE in kinds, (
                f"{resource_type}: unexpected CREATE-only with name match present; "
                f"got kinds {kinds}"
            )
            continue
        assert ChangeKind.CREATE in kinds, (
            f"{resource_type} manifest row must still CREATE without email-style "
            f"matching; got kinds {kinds}"
        )
        manifest_uid_refs = {
            "enterprise_node": "manifest-node",
            "enterprise_role": "manifest-role",
            "enterprise_team": "manifest-team",
        }
        assert any(
            c.kind is ChangeKind.CREATE and c.uid_ref == manifest_uid_refs[resource_type]
            for c in rows
        )
