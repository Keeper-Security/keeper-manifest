"""Tests for human-readable plan explanations."""

from __future__ import annotations

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.plan_explainer import explain


def test_explain_create_row_for_enterprise_user() -> None:
    row = Change(
        kind=ChangeKind.CREATE,
        uid_ref="user.alice",
        resource_type="enterprise_user",
        title="alice",
        after={"email": "alice@acme.com"},
    )

    assert (
        explain(row)
        == "alice will be ADDED because she appears in enterprise.users but has no live Keeper account"
    )


def test_explain_update_row_for_role_field_change() -> None:
    row = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="role.devops",
        resource_type="enterprise_role",
        title="DevOps",
        before={"manage_nodes": False},
        after={"manage_nodes": True},
    )

    assert (
        explain(row)
        == "role 'DevOps' will be UPDATED because manage_nodes changed from false to true in the manifest"
    )


def test_explain_delete_row_mentions_allow_delete() -> None:
    row = Change(
        kind=ChangeKind.DELETE,
        uid_ref="record.prod-db-password",
        resource_type="vault_record",
        title="prod-db-password",
    )

    assert (
        explain(row, allow_delete=True)
        == "vault record 'prod-db-password' will be REMOVED because it is not in the manifest and --allow-delete is set"
    )
