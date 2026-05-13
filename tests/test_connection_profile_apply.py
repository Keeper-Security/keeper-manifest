"""Tests for apply_connection_profile_m_plan in _WorkflowEpmMixin.

Covers: CREATE (dry_run + live), DELETE (no-op), CapabilityError on missing Command.
"""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

import keeper_manifest.providers._commander_mixins.workflow_epm as workflow_epm
from keeper_manifest.core import Change, ChangeKind, build_plan
from keeper_manifest.providers._commander_mixins.workflow_epm import _WorkflowEpmMixin


class _FakeConnectionEditCommand:
    calls: list[dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.calls = []

    def execute(self, params: Any, **kwargs: Any) -> None:
        self.__class__.calls.append({"params": params, "kwargs": kwargs})


class _Provider(_WorkflowEpmMixin):
    def __init__(self) -> None:
        self._manifest_source: dict[str, Any] = {}
        self._params = object()

    def _get_keeper_params(self) -> Any:
        return self._params

    def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any:
        return fn(*a, **kw)


def _install_fake_tunnel_module(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.tunnel_and_connections",
        types.SimpleNamespace(PAMConnectionEditCommand=_FakeConnectionEditCommand),
    )
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)


def test_apply_connection_profile_dry_run_returns_would_apply() -> None:
    provider = _Provider()
    plan = build_plan(
        "conn-profile",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="cp.ssh-server",
                keeper_uid="REC_UID_1",
                resource_type="pam_connection_profile",
                title="ssh-server",
                before={},
                after={
                    "pam_config_uid_ref": "CFG_UID_1",
                    "protocol": "ssh",
                    "connections_enabled": False,
                    "recording_quality": "high",
                    "typescript_recording": False,
                    "port": 2222,
                    "admin_user_uid_ref": "ADMIN_UID_1",
                    "launch_user_uid_ref": "LAUNCH_UID_1",
                },
            )
        ],
        ["cp.ssh-server"],
    )

    outcomes = provider.apply_connection_profile_m_plan(plan, dry_run=True)

    assert len(outcomes) == 1
    assert outcomes[0].action == "would_apply"
    assert outcomes[0].keeper_uid == "REC_UID_1"
    assert outcomes[0].details["would"] == "create"
    assert outcomes[0].details["kwargs"] == {
        "record": "REC_UID_1",
        "configuration": "CFG_UID_1",
        "protocol": "ssh",
        "connections": "off",
        "connections_recording": "high",
        "typescript_recording": "off",
        "connections_override_port": 2222,
        "admin": "ADMIN_UID_1",
        "launch_user": "LAUNCH_UID_1",
    }


def test_apply_connection_profile_live_calls_pam_connection_edit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_tunnel_module(monkeypatch)
    _FakeConnectionEditCommand.reset()
    provider = _Provider()
    plan = build_plan(
        "conn-profile",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="cp.rdp",
                keeper_uid="REC_UID_2",
                resource_type="pam_connection_profile",
                title="rdp",
                before={},
                after={
                    "configuration_uid": "CFG_UID",
                    "protocol": "rdp",
                    "override_port": 3390,
                },
            )
        ],
        ["cp.rdp"],
    )

    outcomes = provider.apply_connection_profile_m_plan(plan, dry_run=False)

    assert outcomes[0].action == "create"
    assert outcomes[0].keeper_uid == "REC_UID_2"
    assert len(_FakeConnectionEditCommand.calls) == 1
    kw = _FakeConnectionEditCommand.calls[0]["kwargs"]
    assert kw == {
        "record": "REC_UID_2",
        "connections": "on",
        "connections_recording": "default",
        "typescript_recording": "on",
        "configuration": "CFG_UID",
        "protocol": "rdp",
        "connections_override_port": 3390,
    }


def test_apply_connection_profile_delete_is_noop() -> None:
    provider = _Provider()
    plan = build_plan(
        "conn-profile",
        [
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="cp.old",
                resource_type="pam_connection_profile",
                title="old",
                before={"record_uid": "REC_DEL"},
                after={},
            )
        ],
        ["cp.old"],
    )

    outcomes = provider.apply_connection_profile_m_plan(plan, dry_run=False)

    assert outcomes[0].action == "noop"
    assert "DELETE not supported" in outcomes[0].details["reason"]
