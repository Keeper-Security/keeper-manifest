"""Regression tests for ``_apply_sharing_plan`` folder-gate relaxation.

History: prior to commit landing alongside this file, ``_apply_sharing_plan``
unconditionally raised ``CapabilityError`` ("keeper-vault-sharing apply
requires a marker shared folder uid") whenever ``_folder_uid`` was unset.
That gate fired even for plans containing nothing but ``sharing_record_share``
rows - direct user-by-email record shares via Commander's ``share-record``
RPC - which structurally do NOT need a folder.

The blocker surfaced during a live review flow: the operator needed to grant cross-MC
access to 5 personal-vault records, but the apply was rejected before
reaching the share-record RPC.

The fix bootstraps the operator project folder (mirroring vault.py's empty-
state bootstrap added in commit 558c07d), and - when bootstrap fails AND the
plan only contains ``sharing_record_share`` rows - allows the apply to land
with a documented warning that sidecar-based idempotency tracking is skipped.

Tests in this module exercise the relaxed gate; they intentionally use the
real ``_apply_sharing_plan`` method rather than mocking it, to lock the
production behaviour in a regression test.
"""

from __future__ import annotations

from typing import Any

import pytest

import keeper_manifest.providers.commander_cli as commander_cli
from keeper_manifest.core import CapabilityError, Change, ChangeKind, build_plan
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _provider_no_folder(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    """Build a CommanderCliProvider with no folder context.

    The vault mixin's ``_ensure_operator_project_folder`` is stubbed to leave
    ``_folder_uid`` None so the sharing gate's bootstrap branch is exercised.
    """
    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
    monkeypatch.setattr(
        commander_cli, "_ensure_keepercommander_version_for_apply", lambda **_kw: None
    )
    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)
    provider = CommanderCliProvider(folder_uid=None)
    monkeypatch.setattr(provider, "_ensure_operator_project_folder", lambda **_kw: None)
    return provider


def _record_share_change(
    uid_ref: str = "share.demoview.readme",
    *,
    record_uid_ref: str = "rec.craig.demo-readme",
    user_email: str = "demoview@example.com",
) -> Change:
    return Change(
        kind=ChangeKind.CREATE,
        uid_ref=uid_ref,
        resource_type="sharing_record_share",
        title=f"share {record_uid_ref} to {user_email}",
        after={
            "record_uid_ref": record_uid_ref,
            "user_email": user_email,
            "can_edit": False,
            "can_share": False,
        },
    )


def test_record_share_only_plan_applies_without_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    """share_records[]-only plan must apply without ``KEEPER_DECLARATIVE_FOLDER``.

    Reproduces the demoview-vault-fix gating bug: without this relaxation the
    apply rejected with ``provider error: keeper-vault-sharing apply requires
    a marker shared folder uid`` even though the share-record RPC needs no
    folder. The dry-run path is sufficient to lock the gate behaviour - the
    gate fires before the per-change dispatch in both dry-run and live paths.
    """
    provider = _provider_no_folder(monkeypatch)
    plan = build_plan(
        "vault-sharing",
        [_record_share_change()],
        ["share.demoview.readme"],
    )

    outcomes = provider._apply_sharing_plan(plan, dry_run=True)

    assert [outcome.action for outcome in outcomes] == ["create"]
    assert outcomes[0].details == {"dry_run": True}
    assert provider._folder_uid is None


def test_record_share_only_live_apply_skips_sidecar(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Live (non-dry-run) record-share apply without folder must skip sidecar writes.

    Without the skip, ``_sharing_upsert_sidecar`` would call ``_vault_add_login_record``
    which depends on ``_folder_uid`` - the apply would crash at the metadata
    write step even though the share-record RPC itself succeeded. The skip path
    is the explicit "degraded idempotency" trade-off documented in the apply
    docstring.
    """
    from types import SimpleNamespace

    rec_uid = "REC_DEMOVIEW_AAAAAAAAA"
    provider = _provider_no_folder(monkeypatch)
    provider._keeper_params = SimpleNamespace(
        record_cache={rec_uid: {"record_uid": rec_uid}},
        record_owner_cache={rec_uid: SimpleNamespace(owner=True)},
    )
    monkeypatch.setattr("keepercommander.api.sync_down", lambda _p: None)
    monkeypatch.setattr(
        "keepercommander.api.get_record_shares",
        lambda p, uids: p.record_cache[rec_uid].__setitem__(
            "shares",
            {
                "user_permissions": [
                    {
                        "username": "demoview@example.com",
                        "editable": False,
                        "shareable": False,
                        "owner": False,
                    }
                ]
            },
        ),
    )
    calls: list[list[str]] = []
    sidecar_calls: list[str] = []

    monkeypatch.setattr(provider, "_run_cmd", lambda args: calls.append(args) or "")
    monkeypatch.setattr(
        provider,
        "_sharing_resolve_record_ref",
        lambda _ref: rec_uid,
    )
    monkeypatch.setattr(
        provider,
        "_sharing_upsert_sidecar",
        lambda *a, **kw: sidecar_calls.append("would-write") or "sidecar-uid",
    )

    plan = build_plan(
        "vault-sharing",
        [_record_share_change()],
        ["share.demoview.readme"],
    )

    outcomes = provider._apply_sharing_plan(plan, dry_run=False)

    assert [outcome.action for outcome in outcomes] == ["create"]
    assert sidecar_calls == [], (
        "sidecar writes must be skipped when _folder_uid is None; otherwise "
        "_vault_add_login_record would dereference a None folder UID."
    )
    rpc_calls = [args for args in calls if args and args[0] == "share-record"]
    assert rpc_calls, "share-record RPC must run even when sidecar is skipped"
    assert "demoview@example.com" in rpc_calls[0]


def test_plan_with_shared_folder_create_still_requires_folder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Plans that touch real folders/ACLs must still hard-fail without a folder.

    The relaxation is intentionally scoped to record-share-only plans - folder
    creates and share-folder ACL writes have no equivalent "no-folder" path
    that preserves correctness, so the gate must keep firing for them.
    """
    provider = _provider_no_folder(monkeypatch)
    plan = build_plan(
        "vault-sharing",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="folder.demoview-share",
                resource_type="sharing_shared_folder",
                title="DemoView Shared Folder",
                after={"path": "/DemoView"},
            ),
        ],
        ["folder.demoview-share"],
    )

    with pytest.raises(CapabilityError) as excinfo:
        provider._apply_sharing_plan(plan, dry_run=True)

    reason = excinfo.value.reason
    next_action = excinfo.value.next_action or ""
    # Wording was updated when the gate was made conditional - "marker shared
    # folder" was misleading (any user folder works). Lock the new wording so a
    # silent rewording can't reintroduce the misleading hint.
    assert "project folder" in reason
    assert "marker shared folder" not in reason
    assert "KEEPER_DECLARATIVE_FOLDER" in next_action or "--folder-uid" in next_action


def test_record_share_only_plan_with_folder_writes_sidecar(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Counter-test - when ``_folder_uid`` IS set, the sidecar write still happens.

    Ensures the skip is strictly conditional and the operator's project-folder
    env var continues to deliver full idempotent state tracking.
    """
    from types import SimpleNamespace

    rec_uid = "REC_DEMOVIEW_AAAAAAAAA"
    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
    monkeypatch.setattr(
        commander_cli, "_ensure_keepercommander_version_for_apply", lambda **_kw: None
    )
    from keeper_manifest.providers import _commander_facade

    provider = CommanderCliProvider(folder_uid="OPERATOR_PROJECT_FOLDER")
    provider._keeper_params = SimpleNamespace(
        record_cache={rec_uid: {"record_uid": rec_uid}},
        record_owner_cache={rec_uid: SimpleNamespace(owner=True)},
        subfolder_record_cache={"OPERATOR_PROJECT_FOLDER": {rec_uid}},
    )
    monkeypatch.setattr("keepercommander.api.sync_down", lambda _p: None)
    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        "keepercommander.api.get_record_shares",
        lambda p, uids: p.record_cache[rec_uid].__setitem__(
            "shares",
            {
                "user_permissions": [
                    {
                        "username": "demoview@example.com",
                        "editable": False,
                        "shareable": False,
                        "owner": False,
                    }
                ]
            },
        ),
    )
    monkeypatch.setattr(provider, "_run_cmd", lambda args: "")
    monkeypatch.setattr(
        provider,
        "_sharing_resolve_record_ref",
        lambda _ref: rec_uid,
    )
    sidecar_calls: list[dict[str, Any]] = []
    monkeypatch.setattr(
        provider,
        "_sharing_upsert_sidecar",
        lambda *, payload, marker, title: (
            sidecar_calls.append({"payload": dict(payload), "marker": dict(marker), "title": title})
            or "sidecar-uid"
        ),
    )

    plan = build_plan(
        "vault-sharing",
        [_record_share_change()],
        ["share.demoview.readme"],
    )

    outcomes = provider._apply_sharing_plan(plan, dry_run=False)

    assert [outcome.action for outcome in outcomes] == ["create"]
    assert len(sidecar_calls) == 1
    assert sidecar_calls[0]["payload"]["user_email"] == "demoview@example.com"
