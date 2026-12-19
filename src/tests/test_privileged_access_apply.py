"""Tests for apply_privileged_access_plan in _WorkflowEpmMixin.

Covers:
1. privileged_user CREATE refuses unsupported authoritative identity route
2. privileged_user CREATE without pam_config_uid → action="noop"
3. privileged_group CREATE → action="noop" (no Commander verb)
4. privileged_group_membership CREATE → PAMAccessGroupAddUserCommand called with correct kwargs
5. privileged_user CREATE with dry_run=True → action="would_apply"
"""

from __future__ import annotations

import importlib
import json
import sys
import types
from pathlib import Path
from typing import Any

import click
import pytest

import keeper_manifest.providers._commander_mixins.workflow_epm as workflow_epm
from keeper_manifest.core import Change, ChangeKind, build_plan
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_privileged_access import PrivilegedAccessManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.privileged_access_diff import compute_privileged_access_diff
from keeper_manifest.providers._commander_mixins.workflow_epm import _WorkflowEpmMixin

cli_main = importlib.import_module("keeper_manifest.cli.main")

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


class _FakeUserListCommand:
    calls: list[dict[str, Any]] = []
    result: Any = []

    @classmethod
    def reset(cls, result: Any | None = None) -> None:
        cls.calls = []
        cls.result = [] if result is None else result

    def execute(self, params: Any, **kwargs: Any) -> Any:
        self.__class__.calls.append({"params": params, "kwargs": kwargs})
        return self.__class__.result


class _FakeGroupListCommand:
    calls: list[dict[str, Any]] = []
    result: Any = []

    @classmethod
    def reset(cls, result: Any | None = None) -> None:
        cls.calls = []
        cls.result = [] if result is None else result

    def execute(self, params: Any, **kwargs: Any) -> Any:
        self.__class__.calls.append({"params": params, "kwargs": kwargs})
        return self.__class__.result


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
        PAMAccessUserListCommand=_FakeUserListCommand,
        PAMAccessGroupListCommand=_FakeGroupListCommand,
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam_cloud.pam_privileged_access",
        fake_module,
    )
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)
    _FakeUserListCommand.reset()
    _FakeGroupListCommand.reset()


def _build_cli_plan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    manifest_text: str,
    provider: object,
) -> Plan:
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(manifest_text)
    monkeypatch.setattr(cli_main, "_make_provider", lambda *args, **kwargs: provider)
    with click.Context(cli_main.main) as ctx:
        cli_main.dispatch_main(ctx, "commander", None)
        return cli_main._build_plan(ctx, manifest_path, allow_delete=False)


# ---------------------------------------------------------------------------
# Test 1: privileged_user CREATE refuses unsupported name-only provisioning
# ---------------------------------------------------------------------------


def test_privileged_user_create_refuses_name_only_provisioning(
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

    with pytest.raises(CapabilityError, match="authoritative user inventory"):
        provider.apply_privileged_access_plan(plan, dry_run=False)
    assert _FakeProvisionCommand.calls == []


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
    _FakeGroupListCommand.reset(
        [
            {
                "id": "native-admins",
                "name": "Admins",
                "users": [{"id": "native-alice", "username": "alice@example.com"}],
            }
        ]
    )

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
                    "_resolved_group_id": "native-admins",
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
    assert kw["username"] == "native-alice"
    assert kw["group_id"] == "native-admins"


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


def test_discover_privileged_access_parses_user_and_group_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_pam_module(monkeypatch)
    _FakeUserListCommand.reset(
        json.dumps(
            [
                {
                    "id": "idp-alice",
                    "username": "alice@example.com",
                    "record_uid": "REC_ALICE",
                }
            ]
        )
    )
    _FakeGroupListCommand.reset(
        [
            {
                "id": "grp-admins",
                "name": "Admins",
                "users": [
                    {
                        "id": "idp-alice",
                        "username": "alice@example.com",
                        "record_uid": "REC_ALICE",
                    }
                ],
            }
        ]
    )
    provider = _Provider()

    live = provider.discover_privileged_access(
        PrivilegedAccessManifestV1.model_validate(
            {
                "schema": "keeper-privileged-access.v1",
                "pam_configuration_uid_ref": "CFG_UID_123",
                "users": [{"uid_ref": "alice", "principal": "alice@example.com"}],
                "groups": [{"uid_ref": "admins", "name": "Admins"}],
                "group_memberships": [
                    {
                        "uid_ref": "alice-admins",
                        "user_uid_ref": "keeper-privileged-access:users:alice",
                        "group_uid_ref": "keeper-privileged-access:groups:admins",
                    }
                ],
            }
        )
    )

    assert _FakeUserListCommand.calls == [
        {
            "params": provider._params,
            "kwargs": {"config_uid": "CFG_UID_123", "output_format": "json"},
        }
    ]
    assert _FakeGroupListCommand.calls == [
        {
            "params": provider._params,
            "kwargs": {"config_uid": "CFG_UID_123", "output_format": "json"},
        }
    ]
    assert live == {
        "users": [
            {
                "uid_ref": "alice",
                "principal": "alice@example.com",
                "pam_configuration_uid_ref": "CFG_UID_123",
                "keeper_uid": "REC_ALICE",
                "idp_user_id": "idp-alice",
            }
        ],
        "groups": [
            {
                "uid_ref": "admins",
                "name": "Admins",
                "pam_configuration_uid_ref": "CFG_UID_123",
                "keeper_uid": "grp-admins",
                "group_id": "grp-admins",
            }
        ],
        "group_memberships": [
            {
                "uid_ref": "alice-admins",
                "user_uid_ref": "keeper-privileged-access:users:alice",
                "group_uid_ref": "keeper-privileged-access:groups:admins",
                "pam_configuration_uid_ref": "CFG_UID_123",
                "username": "alice@example.com",
                "group": "Admins",
                "group_id": "grp-admins",
                "keeper_uid": "grp-admins:alice@example.com",
            }
        ],
    }


def test_privileged_access_diff_marks_matching_live_rows_noop() -> None:
    manifest = PrivilegedAccessManifestV1.model_validate(
        {
            "schema": "keeper-privileged-access.v1",
            "pam_configuration_uid_ref": "CFG_UID_123",
            "users": [{"uid_ref": "alice", "principal": "alice@example.com"}],
            "groups": [{"uid_ref": "admins", "name": "Admins"}],
            "group_memberships": [
                {
                    "uid_ref": "alice-admins",
                    "user_uid_ref": "keeper-privileged-access:users:alice",
                    "group_uid_ref": "keeper-privileged-access:groups:admins",
                }
            ],
        }
    )

    changes = compute_privileged_access_diff(
        manifest,
        {
            "users": [
                {
                    "principal": "alice@example.com",
                    "pam_configuration_uid_ref": "CFG_UID_123",
                    "keeper_uid": "REC_ALICE",
                }
            ],
            "groups": [
                {
                    "name": "Admins",
                    "pam_configuration_uid_ref": "CFG_UID_123",
                    "keeper_uid": "grp-admins",
                    "group_id": "grp-admins",
                }
            ],
            "group_memberships": [
                {
                    "username": "alice@example.com",
                    "group": "Admins",
                    "pam_configuration_uid_ref": "CFG_UID_123",
                    "keeper_uid": "grp-admins:alice@example.com",
                }
            ],
        },
    )

    assert [change.kind for change in changes] == [
        ChangeKind.NOOP,
        ChangeKind.NOOP,
        ChangeKind.NOOP,
    ]
    assert [change.keeper_uid for change in changes] == [
        "REC_ALICE",
        "grp-admins",
        "grp-admins:alice@example.com",
    ]


def test_plan_uses_privileged_access_discover_snapshot(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class Provider:
        def discover_privileged_access(self, manifest_source: object) -> dict[str, object]:
            assert isinstance(manifest_source, PrivilegedAccessManifestV1)
            return {
                "users": [
                    {
                        "principal": "alice@example.com",
                        "pam_configuration_uid_ref": "CFG_UID_123",
                        "keeper_uid": "REC_ALICE",
                    }
                ],
                "groups": [
                    {
                        "name": "Admins",
                        "pam_configuration_uid_ref": "CFG_UID_123",
                        "keeper_uid": "grp-admins",
                        "group_id": "grp-admins",
                    }
                ],
                "group_memberships": [
                    {
                        "username": "alice@example.com",
                        "group": "Admins",
                        "pam_configuration_uid_ref": "CFG_UID_123",
                        "keeper_uid": "grp-admins:alice@example.com",
                    }
                ],
            }

        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

    plan = _build_cli_plan(
        monkeypatch,
        tmp_path,
        """
schema: keeper-privileged-access.v1
pam_configuration_uid_ref: CFG_UID_123
users:
  - uid_ref: alice
    principal: alice@example.com
groups:
  - uid_ref: admins
    name: Admins
group_memberships:
  - uid_ref: alice-admins
    user_uid_ref: keeper-privileged-access:users:alice
    group_uid_ref: keeper-privileged-access:groups:admins
""",
        Provider(),
    )

    assert [change.kind for change in plan.changes] == [
        ChangeKind.NOOP,
        ChangeKind.NOOP,
        ChangeKind.NOOP,
    ]
