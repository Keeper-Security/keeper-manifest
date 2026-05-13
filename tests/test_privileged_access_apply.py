"""Tests for apply_privileged_access_plan in _WorkflowEpmMixin.

Covers:
1. privileged_user CREATE with pam_config_uid → PAMAccessUserProvisionCommand called with correct kwargs
2. privileged_user CREATE without pam_config_uid → action="noop"
3. privileged_group CREATE → action="noop" (no Commander verb)
4. privileged_group_membership CREATE → PAMAccessGroupAddUserCommand called with correct kwargs
5. privileged_user CREATE with dry_run=True → action="would_apply"
"""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

import keeper_manifest.providers._commander_mixins.workflow_epm as workflow_epm
from keeper_manifest.core import Change, ChangeKind, build_plan
from keeper_manifest.providers._commander_mixins.workflow_epm import _WorkflowEpmMixin


# ---------------------------------------------------------------------------
# Fake command classes
# ---------------------------------------------------------------------------


class _FakeProvisionCommand:
    calls: list[dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.calls = []

    def execute(self, params: Any, **kwargs: Any) -> None:
        self.__class__.calls.append({"params": params, "kwargs": kwargs})


class _FakeDeprovisionCommand:
    calls: list[dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.calls = []

    def execute(self, params: Any, **kwargs: Any) -> None:
        self.__class__.calls.append({"params": params, "kwargs": kwargs})


class _FakeGroupAddCommand:
    calls: list[dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.calls = []

    def execute(self, params: Any, **kwargs: Any) -> None:
        self.__class__.calls.append({"params": params, "kwargs": kwargs})


class _FakeGroupRemoveCommand:
    calls: list[dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.calls = []

    def execute(self, params: Any, **kwargs: Any) -> None:
        self.__class__.calls.append({"params": params, "kwargs": kwargs})


# ---------------------------------------------------------------------------
# Minimal provider stub
# ---------------------------------------------------------------------------


class _Provider(_WorkflowEpmMixin):
    def __init__(self) -> None:
        self._manifest_source: dict[str, Any] = {}
        self._params = object()

    def _get_keeper_params(self) -> Any:
        return self._params

    def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any:
        return fn(*a, **kw)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _install_fake_pam_module(monkeypatch: pytest.MonkeyPatch) -> None:
    """Inject fake PAM privileged-access commands into sys.modules."""
    fake_module = types.SimpleNamespace(
        PAMAccessUserProvisionCommand=_FakeProvisionCommand,
        PAMAccessUserDeprovisionCommand=_FakeDeprovisionCommand,
        PAMAccessGroupAddUserCommand=_FakeGroupAddCommand,
        PAMAccessGroupRemoveUserCommand=_FakeGroupRemoveCommand,
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam_cloud.pam_privileged_access",
        fake_module,
    )
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)


# ---------------------------------------------------------------------------
# Test 1: privileged_user CREATE with pam_config_uid → provision called
# ---------------------------------------------------------------------------


def test_privileged_user_create_calls_provision_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_pam_module(monkeypatch)
    _FakeProvisionCommand.reset()

    provider = _Provider()
    plan = build_plan(
        "priv-access",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="alice",
                resource_type="privileged_user",
                title="alice@example.com",
                before={},
                after={
                    "uid_ref": "alice",
                    "principal": "alice@example.com",
                    "_pam_config_uid": "CFG_UID_123",
                },
            )
        ],
        ["alice"],
    )

    outcomes = provider.apply_privileged_access_plan(plan, dry_run=False)

    assert len(outcomes) == 1
    assert outcomes[0].action == "create"
    assert outcomes[0].uid_ref == "alice"
    assert len(_FakeProvisionCommand.calls) == 1
    kw = _FakeProvisionCommand.calls[0]["kwargs"]
    assert kw["config_uid"] == "CFG_UID_123"
    assert kw["username"] == "alice@example.com"
    assert kw["save_record"] is True


# ---------------------------------------------------------------------------
# Test 2: privileged_user CREATE without pam_config_uid → noop
# ---------------------------------------------------------------------------


def test_privileged_user_create_without_pam_config_uid_is_noop() -> None:
    provider = _Provider()
    plan = build_plan(
        "priv-access",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="bob",
                resource_type="privileged_user",
                title="bob@example.com",
                before={},
                after={
                    "uid_ref": "bob",
                    "principal": "bob@example.com",
                    # No _pam_config_uid
                },
            )
        ],
        ["bob"],
    )

    outcomes = provider.apply_privileged_access_plan(plan, dry_run=False)

    assert len(outcomes) == 1
    assert outcomes[0].action == "noop"
    assert "pam_config_uid" in outcomes[0].details["reason"]


# ---------------------------------------------------------------------------
# Test 3: privileged_group CREATE → noop (no Commander verb)
# ---------------------------------------------------------------------------


def test_privileged_group_create_is_noop() -> None:
    provider = _Provider()
    plan = build_plan(
        "priv-access",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="admins",
                resource_type="privileged_group",
                title="Admins",
                before={},
                after={"uid_ref": "admins", "name": "Admins"},
            )
        ],
        ["admins"],
    )

    outcomes = provider.apply_privileged_access_plan(plan, dry_run=False)

    assert len(outcomes) == 1
    assert outcomes[0].action == "noop"
    assert "group_memberships" in outcomes[0].details["reason"]


# ---------------------------------------------------------------------------
# Test 4: privileged_group_membership CREATE → PAMAccessGroupAddUserCommand
# ---------------------------------------------------------------------------


def test_privileged_group_membership_create_calls_group_add_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_pam_module(monkeypatch)
    _FakeGroupAddCommand.reset()

    provider = _Provider()
    plan = build_plan(
        "priv-access",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="membership-alice-admins",
                resource_type="privileged_group_membership",
                title="membership-alice-admins",
                before={},
                after={
                    "uid_ref": "membership-alice-admins",
                    "user_uid_ref": "keeper-privileged-access:users:alice",
                    "group_uid_ref": "keeper-privileged-access:groups:admins",
                    "_resolved_principal": "alice@example.com",
                    "_resolved_group_name": "Admins",
                    "_pam_config_uid": "CFG_UID_456",
                },
            )
        ],
        ["membership-alice-admins"],
    )

    outcomes = provider.apply_privileged_access_plan(plan, dry_run=False)

    assert len(outcomes) == 1
    assert outcomes[0].action == "create"
    assert len(_FakeGroupAddCommand.calls) == 1
    kw = _FakeGroupAddCommand.calls[0]["kwargs"]
    assert kw["config_uid"] == "CFG_UID_456"
    assert kw["username"] == "alice@example.com"
    assert kw["group_id"] == "Admins"


# ---------------------------------------------------------------------------
# Test 5: privileged_user CREATE with dry_run=True → action="would_apply"
# ---------------------------------------------------------------------------


def test_privileged_user_create_dry_run_returns_would_apply() -> None:
    provider = _Provider()
    plan = build_plan(
        "priv-access",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="carol",
                resource_type="privileged_user",
                title="carol@example.com",
                before={},
                after={
                    "uid_ref": "carol",
                    "principal": "carol@example.com",
                    "_pam_config_uid": "CFG_UID_789",
                },
            )
        ],
        ["carol"],
    )

    outcomes = provider.apply_privileged_access_plan(plan, dry_run=True)

    assert len(outcomes) == 1
    assert outcomes[0].action == "would_apply"
    assert outcomes[0].uid_ref == "carol"
    assert outcomes[0].details["would"] == "create"
    assert outcomes[0].details["kwargs"]["config_uid"] == "CFG_UID_789"
    assert outcomes[0].details["kwargs"]["username"] == "carol@example.com"
    assert outcomes[0].details["kwargs"]["save_record"] is True
