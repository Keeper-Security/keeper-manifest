"""Tests for apply_connection_profile_m_plan in _WorkflowEpmMixin.

Covers: CREATE (dry_run + live), DELETE (no-op), CapabilityError on missing Command.
"""

from __future__ import annotations

import sys
import types
from importlib import import_module
from typing import Any

import pytest

import keeper_manifest.providers._commander_mixins.workflow_epm as workflow_epm
from keeper_manifest.core import Change, ChangeKind, build_plan
from keeper_manifest.core.connection_profile_diff import compute_connection_profile_diff
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.models_connection_profile import PamConnectionProfileManifestV1
from keeper_manifest.providers._commander_mixins.workflow_epm import _WorkflowEpmMixin

cli_main = import_module("keeper_manifest.cli.main")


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
        self._records: list[LiveRecord] = []

    def _get_keeper_params(self) -> Any:
        return self._params

    def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any:
        return fn(*a, **kw)

    def discover(self) -> list[LiveRecord]:
        return self._records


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
                    "recording": True,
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
        "config": "CFG_UID_1",
        "protocol": "ssh",
        "connections": "off",
        "recording": "on",
        "typescriptrecording": "off",
        "connections_override_port": 2222,
        "admin": "ADMIN_UID_1",
        "launch_user": "LAUNCH_UID_1",
    }


def test_apply_connection_profile_live_calls_pam_connection_edit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_tunnel_module(monkeypatch)
    _FakeConnectionEditCommand.reset()
    rec_uid = "REC_UID_2_AAAAAAAAAAAA"
    cfg_uid = "CFG_UID_AAAAAAAAAAAAAA"
    provider = _Provider()
    provider._params = types.SimpleNamespace(
        record_cache={rec_uid: {}, cfg_uid: {}},
        record_owner_cache={
            rec_uid: types.SimpleNamespace(owner=True),
            cfg_uid: types.SimpleNamespace(owner=True),
        },
    )
    plan = build_plan(
        "conn-profile",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="cp.rdp",
                keeper_uid=rec_uid,
                resource_type="pam_connection_profile",
                title="rdp",
                before={},
                after={
                    "configuration_uid": cfg_uid,
                    "protocol": "rdp",
                    "override_port": 3390,
                },
            )
        ],
        ["cp.rdp"],
    )

    outcomes = provider.apply_connection_profile_m_plan(plan, dry_run=False)

    assert outcomes[0].action == "create"
    assert outcomes[0].keeper_uid == rec_uid
    assert len(_FakeConnectionEditCommand.calls) == 1
    kw = _FakeConnectionEditCommand.calls[0]["kwargs"]
    assert kw == {
        "record": rec_uid,
        "config": cfg_uid,
        "protocol": "rdp",
        "connections_override_port": 3390,
    }


def test_apply_connection_profile_delete_fails_closed() -> None:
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

    with pytest.raises(CapabilityError, match="DELETE.*unsupported"):
        provider.apply_connection_profile_m_plan(plan, dry_run=False)


def test_connection_profile_diff_noops_after_live_readback() -> None:
    manifest = PamConnectionProfileManifestV1.model_validate(
        {
            "schema": "pam-connection-profile.v1",
            "name": "conn-profile",
            "profiles": [
                {
                    "uid_ref": "cp.ssh",
                    "name": "SSH",
                    "protocol": "ssh",
                    "record_uid_ref": "keeper-vault:records:REC_UID",
                    "ssh": {"port": 2222},
                }
            ],
        }
    )

    changes = compute_connection_profile_diff(
        manifest,
        {
            "REC_UID": {
                "keeper_uid": "REC_UID",
                "record_uid": "REC_UID",
                "title": "SSH Resource",
                "protocol": "ssh",
                "port": 2222,
            }
        },
        manifest_name="conn-profile",
    )

    assert [change.kind for change in changes] == [ChangeKind.NOOP]
    assert changes[0].keeper_uid == "REC_UID"
    assert changes[0].before == {"protocol": "ssh", "port": 2222}


def test_discover_connection_profile_m_is_manifest_scoped() -> None:
    manifest = PamConnectionProfileManifestV1.model_validate(
        {
            "schema": "pam-connection-profile.v1",
            "name": "conn-profile",
            "profiles": [
                {
                    "uid_ref": "cp.ssh",
                    "name": "SSH",
                    "protocol": "ssh",
                    "record_uid_ref": "keeper-vault:records:REC_UID",
                    "ssh": {"port": 2222},
                }
            ],
        }
    )
    provider = _Provider()
    provider._records = [
        LiveRecord(
            keeper_uid="REC_UID",
            title="SSH Resource",
            resource_type="pamMachine",
            payload={
                "fields": [
                    {
                        "type": "pamSettings",
                        "value": [{"connection": {"protocol": "ssh", "port": 2222}}],
                    }
                ]
            },
        ),
        LiveRecord(
            keeper_uid="OTHER_UID",
            title="Other Resource",
            resource_type="pamMachine",
            payload={
                "fields": [
                    {
                        "type": "pamSettings",
                        "value": [{"connection": {"protocol": "rdp", "port": 3389}}],
                    }
                ]
            },
        ),
    ]

    state = provider.discover_connection_profile_m(manifest)

    assert list(state) == ["REC_UID"]
    assert state["REC_UID"]["protocol"] == "ssh"
    assert state["REC_UID"]["port"] == 2222


def test_connection_profile_plan_dispatch_uses_live_readback_state() -> None:
    assert cli_main._PLAN_STATE_ATTRS["connection_profile_m"] == "live_connection_profiles"


def test_connection_profile_explicit_false_flags_use_native_parser_destinations():
    from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
        _connection_profile_command_kwargs,
    )

    change = Change(
        ChangeKind.UPDATE,
        "profile",
        "pam_connection_profile",
        "Profile",
        keeper_uid="UID",
        after={
            "recording": False,
            "typescript_recording": False,
            "key_events": False,
            "pam_config_uid_ref": "CFG",
        },
    )
    kwargs = _connection_profile_command_kwargs(change)
    assert kwargs["recording"] == "off" and kwargs["typescriptrecording"] == "off"
    assert kwargs["key_events"] == "off" and kwargs["config"] == "CFG"
    assert "connections" not in kwargs


def test_native_connection_profile_refuses_declared_unmapped_options_before_discovery():
    from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
        discover_connection_profile_m,
    )

    provider = types.SimpleNamespace(
        discover=lambda: pytest.fail("readback happened before field preflight")
    )
    with pytest.raises(CapabilityError, match="proxy|unsupported"):
        discover_connection_profile_m(
            provider,
            {
                "profiles": [
                    {
                        "name": "SSH",
                        "protocol": "ssh",
                        "record_uid_ref": "UID",
                        "proxy": {"host": "proxy"},
                    }
                ]
            },
        )


def test_a2_07_discover_connection_profile_without_folder_uid_hydrates_cold_record_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    from keepercommander.params import KeeperParams

    from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
        discover_connection_profile_m,
    )
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    cold_params = KeeperParams()
    cold_params.session_token = "conn-prof-cold-session"  # pragma: allowlist secret
    assert cold_params.record_cache == {}

    rec_uid = "ConnProfRecUid12345678"
    sync_calls: list[object] = []

    def fake_sync_down(p: KeeperParams) -> None:
        sync_calls.append(p)
        p.record_cache[rec_uid] = {
            "record_uid": rec_uid,
            "version": 6,
            "record_key_unencrypted": b"x" * 32,
            "data_unencrypted": json.dumps(
                {
                    "type": "pamMachine",
                    "title": "Bastion SSH",
                    "fields": [
                        {
                            "type": "pamSettings",
                            "value": [{"connection": {"protocol": "ssh", "port": 2222}}],
                        }
                    ],
                    "custom": [],
                }
            ),
        }

    monkeypatch.setattr("keepercommander.api.sync_down", fake_sync_down)

    import keeper_manifest.providers.commander_cli as commander_cli

    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
    provider = CommanderCliProvider(folder_uid=None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: cold_params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    # Unmapped options must still fail closed FIRST before any vault sync happens.
    with pytest.raises(CapabilityError, match="proxy|unsupported"):
        discover_connection_profile_m(
            provider,
            {
                "profiles": [
                    {
                        "name": "Bad SSH",
                        "protocol": "ssh",
                        "record_uid_ref": rec_uid,
                        "proxy": {"host": "proxy.internal"},
                    }
                ]
            },
        )
    assert sync_calls == []

    # Valid profile without --folder-uid hydrates cold record_cache once and returns target row.
    manifest = PamConnectionProfileManifestV1.model_validate(
        {
            "schema": "pam-connection-profile.v1",
            "name": "conn-profiles",
            "profiles": [
                {
                    "uid_ref": "prof.ssh",
                    "name": "Bastion SSH",
                    "protocol": "ssh",
                    "record_uid_ref": f"keeper-vault:records:{rec_uid}",
                    "ssh": {"port": 2222},
                }
            ],
        }
    )
    state = discover_connection_profile_m(provider, manifest)
    assert len(sync_calls) == 1
    assert list(state) == [rec_uid]
    assert state[rec_uid]["protocol"] == "ssh"
    assert state[rec_uid]["port"] == 2222
