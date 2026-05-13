"""G2 Block 1+2 — diff engine for ``msp-target-admin-bootstrap.v1``.

Bootstrap-only family: only CREATE/NOOP/CONFLICT are emitted. NEVER UPDATE
(operators cannot mutate an existing admin's password / encrypted user data
through this family) and NEVER DELETE (this family does not own user
lifecycle — orphan tenants stay in the tenant and are out of scope).

Identity matching is email-as-secondary-key, mirroring the Phase F path in
``keeper_manifest/core/enterprise_diff.py``: case-insensitive, ``casefold()``
comparison after ``strip()``. A manifest row whose email matches a live
tenant user produces a NOOP row populated with the live ``keeper_uid``.

The temp master password is generated server-side by Commander
(``CreateEnterpriseUserCommand.execute`` -> ``EnterpriseUsersProvision.authVerifier``)
and stashed in the MSP admin vault — it is NEVER part of manifest input
nor diff output. The "redaction sanity" test guards against ever adding
a password field by accident in a future refactor.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    MspTargetAdminBootstrapManifestV1,
)
from keeper_manifest.core.msp_target_admin_bootstrap_diff import (
    compute_msp_target_admin_bootstrap_diff,
    summarise_changes,
)

_TENANT_USER_ALICE = {
    "uid_ref": "user.42",
    "keeper_uid": "42",
    "email": "alice@acme.com",
    "status": "active",
}

_TENANT_USER_BOB_INVITED = {
    "uid_ref": "user.43",
    "keeper_uid": "43",
    "email": "bob@acme.com",
    "status": "invited",
}

_TENANT_USER_FOO = {
    "uid_ref": "user.99",
    "keeper_uid": "99",
    "email": "foo@bar.com",
    "status": "active",
}


def _manifest(
    *rows: dict[str, Any], target_mc: str | int = 329108
) -> MspTargetAdminBootstrapManifestV1:
    return MspTargetAdminBootstrapManifestV1.model_validate(
        {
            "schema": MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
            "target_mc": target_mc,
            "admin_bootstraps": list(rows),
        }
    )


def _row(uid_ref: str, email: str, **kwargs: Any) -> dict[str, Any]:
    out = {"uid_ref": uid_ref, "email": email}
    out.update(kwargs)
    return out


def _no_password_anywhere(payload: Any) -> None:
    blob = json.dumps(payload, default=str).lower()
    assert "password" not in blob
    assert "temp_password" not in blob
    assert "master_password" not in blob


# ---------------------------------------------------------------------------
# Test 1 — no live match → CREATE
# ---------------------------------------------------------------------------


def test_diff_create_when_no_matching_email_in_tenant() -> None:
    """Manifest declares an admin email; tenant has no user with that email → 1 CREATE row."""
    manifest = _manifest(_row("g2-smoke-admin", "admin+g2-smoke@acme.com"))
    changes = compute_msp_target_admin_bootstrap_diff(
        manifest, live_tenant_users=[_TENANT_USER_ALICE, _TENANT_USER_BOB_INVITED]
    )
    assert len(changes) == 1
    change = changes[0]
    assert change.kind is ChangeKind.CREATE
    assert change.resource_type == "msp_target_admin_bootstrap"
    assert change.uid_ref == "g2-smoke-admin"
    assert change.keeper_uid is None
    assert change.after.get("email") == "admin+g2-smoke@acme.com"
    # Observable state stays null in diff phase — apply populates it.
    assert change.after.get("stashed_record_uid") is None
    _no_password_anywhere([c.__dict__ for c in changes])


# ---------------------------------------------------------------------------
# Test 2 — live tenant has matching email → NOOP populated with live keeper_uid
# ---------------------------------------------------------------------------


def test_diff_noop_when_matching_email_in_tenant() -> None:
    """When email matches (active OR invited), emit NOOP with live keeper_uid."""
    for live_user in (_TENANT_USER_ALICE, _TENANT_USER_BOB_INVITED):
        manifest = _manifest(_row("any-handle", live_user["email"]))
        changes = compute_msp_target_admin_bootstrap_diff(manifest, live_tenant_users=[live_user])
        assert len(changes) == 1
        change = changes[0]
        assert change.kind is ChangeKind.NOOP
        assert change.keeper_uid == live_user["keeper_uid"]
        assert "email match" in (change.reason or "").lower()


# ---------------------------------------------------------------------------
# Test 3 — case-insensitive match
# ---------------------------------------------------------------------------


def test_diff_noop_case_insensitive_match() -> None:
    """Manifest email is mixed-case; tenant returns lower-case → NOOP."""
    manifest = _manifest(_row("foo-handle", "Foo@Bar.com"))
    changes = compute_msp_target_admin_bootstrap_diff(
        manifest, live_tenant_users=[_TENANT_USER_FOO]
    )
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.NOOP
    assert changes[0].keeper_uid == "99"


# ---------------------------------------------------------------------------
# Test 4 — CONFLICT when one manifest email matches multiple tenant users
# ---------------------------------------------------------------------------


def test_diff_conflict_when_email_collides_with_multiple_tenant_users() -> None:
    """Two live users share an email (rare tenant anomaly) → CONFLICT, defensive."""
    duplicate = {
        "uid_ref": "user.55",
        "keeper_uid": "55",
        "email": _TENANT_USER_ALICE["email"],
        "status": "active",
    }
    manifest = _manifest(_row("alice-bootstrap", _TENANT_USER_ALICE["email"]))
    changes = compute_msp_target_admin_bootstrap_diff(
        manifest, live_tenant_users=[_TENANT_USER_ALICE, duplicate]
    )
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CONFLICT
    assert (
        "duplicate" in (changes[0].reason or "").lower()
        or "ambig" in (changes[0].reason or "").lower()
    )


# ---------------------------------------------------------------------------
# Test 5 — observable state populated on NOOP (keeper_uid yes, stashed_record_uid no)
# ---------------------------------------------------------------------------


def test_diff_observable_state_populated_on_noop() -> None:
    """NOOP: keeper_uid set from live; stashed_record_uid stays null in diff phase."""
    manifest = _manifest(_row("alice-bootstrap", _TENANT_USER_ALICE["email"]))
    changes = compute_msp_target_admin_bootstrap_diff(
        manifest, live_tenant_users=[_TENANT_USER_ALICE]
    )
    assert len(changes) == 1
    change = changes[0]
    assert change.kind is ChangeKind.NOOP
    assert change.keeper_uid == "42"
    assert change.after.get("stashed_record_uid") is None


# ---------------------------------------------------------------------------
# Test 6 — multiple manifest rows are independently classified
# ---------------------------------------------------------------------------


def test_diff_multiple_rows_in_manifest_independent() -> None:
    """3 rows, 2 match → 2 NOOP + 1 CREATE."""
    manifest = _manifest(
        _row("alice", _TENANT_USER_ALICE["email"]),
        _row("bob", _TENANT_USER_BOB_INVITED["email"]),
        _row("charlie-new", "admin+charlie@acme.com"),
    )
    changes = compute_msp_target_admin_bootstrap_diff(
        manifest,
        live_tenant_users=[_TENANT_USER_ALICE, _TENANT_USER_BOB_INVITED, _TENANT_USER_FOO],
    )
    kinds = sorted(c.kind.value for c in changes)
    assert kinds == ["create", "noop", "noop"]
    creates = [c for c in changes if c.kind is ChangeKind.CREATE]
    assert creates[0].uid_ref == "charlie-new"


# ---------------------------------------------------------------------------
# Test 7 — diff JSON scrubs any password-like key on `after` (sanity)
# ---------------------------------------------------------------------------


def test_diff_redacts_password_field_if_present() -> None:
    """Defence-in-depth sanity: even if `after` somehow contains a password, JSON output scrubs it.

    The model rejects password fields at load time (extra=forbid + no field),
    so this is purely a future-proofing check.
    """
    manifest = _manifest(_row("alice", "alice2@example.com"))
    changes = compute_msp_target_admin_bootstrap_diff(manifest, live_tenant_users=[])
    # Forcibly inject a hostile field and ensure the serialised form scrubs it.
    changes[0].after = dict(changes[0].after)
    changes[0].after["password"] = "should-never-appear"
    # The diff helper exposes a sanitiser the CLI uses before serialising changes.
    from keeper_manifest.core.msp_target_admin_bootstrap_diff import scrub_password_fields

    scrubbed = [scrub_password_fields(c) for c in changes]
    _no_password_anywhere(scrubbed)


# ---------------------------------------------------------------------------
# Test 8 — DELETE never emitted for unmanaged tenant users
# ---------------------------------------------------------------------------


def test_diff_delete_unmanaged_users_not_emitted() -> None:
    """Tenant has many users not in manifest → diff stays silent on them (no DELETE)."""
    manifest = _manifest(_row("alice", _TENANT_USER_ALICE["email"]))
    changes = compute_msp_target_admin_bootstrap_diff(
        manifest,
        live_tenant_users=[_TENANT_USER_ALICE, _TENANT_USER_BOB_INVITED, _TENANT_USER_FOO],
    )
    kinds = {c.kind for c in changes}
    assert ChangeKind.DELETE not in kinds
    assert ChangeKind.SKIP not in kinds
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.NOOP


# ---------------------------------------------------------------------------
# Test 9 — summary counts
# ---------------------------------------------------------------------------


def test_diff_summary_counts_correct() -> None:
    """Top-level summary {create, update, delete, conflict, noop} is accurate."""
    duplicate = {
        "uid_ref": "user.55",
        "keeper_uid": "55",
        "email": "duplicate-victim@acme.com",
        "status": "active",
    }
    duplicate_twin = dict(duplicate, uid_ref="user.56", keeper_uid="56")
    manifest = _manifest(
        _row("alice", _TENANT_USER_ALICE["email"]),
        _row("conflict-row", duplicate["email"]),
        _row("create-row", "admin+new-create@acme.com"),
    )
    changes = compute_msp_target_admin_bootstrap_diff(
        manifest,
        live_tenant_users=[_TENANT_USER_ALICE, duplicate, duplicate_twin],
    )
    summary = summarise_changes(changes)
    assert summary == {
        "create": 1,
        "update": 0,
        "delete": 0,
        "conflict": 1,
        "noop": 1,
    }


# ---------------------------------------------------------------------------
# Test 10 — empty live → all rows go to CREATE
# ---------------------------------------------------------------------------


def test_diff_empty_live_tenant_emits_create_for_each_row() -> None:
    """Empty MC user list → every manifest row is CREATE."""
    manifest = _manifest(
        _row("alpha", "alpha@acme.com"),
        _row("beta", "beta@acme.com"),
    )
    changes = compute_msp_target_admin_bootstrap_diff(manifest, live_tenant_users=[])
    assert len(changes) == 2
    assert {c.kind for c in changes} == {ChangeKind.CREATE}


def _kind_seq(changes: Iterable[Any]) -> list[str]:
    return [c.kind.value for c in changes]


def test_diff_returns_stable_order_matching_manifest() -> None:
    """Diff preserves manifest order (declared-order, first-match) for predictable CLI output."""
    manifest = _manifest(
        _row("zulu", "zulu@example.com"),
        _row("alpha", "alpha@example.com"),
        _row("mike", "mike@example.com"),
    )
    changes = compute_msp_target_admin_bootstrap_diff(manifest, live_tenant_users=[])
    assert [c.uid_ref for c in changes] == ["zulu", "alpha", "mike"]
    assert _kind_seq(changes) == ["create", "create", "create"]


# Pytest fail-safe: make a noisy assertion if the diff helper hasn't landed yet.
def test_diff_module_exports_expected_symbols() -> None:
    from keeper_manifest.core import msp_target_admin_bootstrap_diff as mod

    for sym in (
        "compute_msp_target_admin_bootstrap_diff",
        "summarise_changes",
        "scrub_password_fields",
    ):
        assert hasattr(mod, sym), f"missing {sym!r} in {mod.__name__}"


# Guard that pytest sees the test file even if Block 2 hasn't landed yet.
@pytest.mark.skipif(False, reason="ensures file is collected by the runner")
def test_diff_module_importable() -> None:
    import keeper_manifest.core.msp_target_admin_bootstrap_diff  # noqa: F401
