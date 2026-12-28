"""Commander in-process KSM app delete and share-update helpers."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest
from keepercommander.params import RecordOwner

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from tests._fakes.commander import FakeKeeperParams, FakeKsmCommand

APP_UID = "AAAAAAAAAAAAAAAAAAAAAA"
REC_UID = "CCCCCCCCCCCCCCCCCCCCCA"  # pragma: allowlist secret


def _owned_params() -> FakeKeeperParams:
    params = FakeKeeperParams()
    params.add_app(uid=APP_UID, title="API Service")
    return params


class _LifecycleKsmCommand(FakeKsmCommand):
    remove_calls: list[dict[str, Any]] = []
    update_share_calls: list[dict[str, Any]] = []
    shares_state: dict[str, bool] = {REC_UID: False}

    @classmethod
    def reset(cls) -> None:
        super().reset()
        cls.remove_calls = []
        cls.update_share_calls = []
        cls.shares_state = {REC_UID: False}

    @classmethod
    def get_app_info(cls, _params: FakeKeeperParams, app_uids: list[str] | str) -> list[Any]:
        uids = [app_uids] if isinstance(app_uids, str) else list(app_uids)
        return [
            types.SimpleNamespace(
                appRecordUid=uid,
                shares=[
                    types.SimpleNamespace(secretUid=suid, editable=edit)
                    for suid, edit in cls.shares_state.items()
                ],
                clients=[],
            )
            for uid in uids
        ]

    @classmethod
    def remove_v5_app(
        cls,
        params: FakeKeeperParams,
        app_name_or_uid: str,
        purge: bool,
        force: bool,
    ) -> None:
        cls.remove_calls.append(
            {
                "app_name_or_uid": app_name_or_uid,
                "purge": purge,
                "force": force,
            }
        )
        params.record_cache.pop(app_name_or_uid, None)

    @classmethod
    def update_app_share(
        cls,
        params: FakeKeeperParams,
        secret_uids: list[str],
        app_name_or_uid: str,
        is_editable: bool,
    ) -> None:
        cls.update_share_calls.append(
            {
                "secret_uids": list(secret_uids),
                "app_name_or_uid": app_name_or_uid,
                "is_editable": is_editable,
            }
        )
        for suid in secret_uids:
            cls.shares_state[suid] = bool(is_editable)

    @staticmethod
    def resolve_secret_uids(_params: FakeKeeperParams, secret_uids: list[str]) -> list[str]:
        return secret_uids

    @classmethod
    def share_secret(
        cls,
        *,
        params: FakeKeeperParams,
        app_uid: str,
        master_key: bytes,
        secret_uids: list[str],
        is_editable: bool,
    ) -> None:
        assert cls.get_app_record(params, app_uid)["record_key_unencrypted"] == master_key
        cls.share_calls.append(
            {
                "secret_uids": secret_uids,
                "app_name_or_uid": app_uid,
                "is_editable": is_editable,
            }
        )
        for suid in secret_uids:
            cls.shares_state[suid] = bool(is_editable)

    @staticmethod
    def update_secrets_user_permissions(_params: FakeKeeperParams, _app_uid: str) -> None:
        return None


def _install_fake_ksm_module(
    monkeypatch, command: type[Any], *, owned_app_uids: tuple[str, ...] = ()
) -> None:
    keepercommander_module = types.ModuleType("keepercommander")
    api_module = types.ModuleType("keepercommander.api")
    commands_module = types.ModuleType("keepercommander.commands")
    ksm_module = types.ModuleType("keepercommander.commands.ksm")
    setattr(keepercommander_module, "__path__", [])
    setattr(commands_module, "__path__", [])

    def sync_down(params: FakeKeeperParams) -> None:
        params.sync_calls += 1
        params.record_owner_cache = {uid: RecordOwner(True, b"self") for uid in owned_app_uids}

    api_module.sync_down = sync_down
    setattr(keepercommander_module, "api", api_module)
    setattr(keepercommander_module, "commands", commands_module)
    setattr(commands_module, "ksm", ksm_module)
    ksm_module.KSMCommand = command
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.ksm", ksm_module)


def _provider(params: FakeKeeperParams) -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._keeper_params = params
    provider._keeper_login_attempted = False
    provider._ksm_app_rows_cache = None
    provider._with_keeper_session_refresh = lambda operation: operation()
    provider._get_keeper_params = lambda: params
    return provider


def test_ksm_app_remove_calls_commander_remove_v5_app(monkeypatch) -> None:
    params = _owned_params()
    _LifecycleKsmCommand.reset()
    _install_fake_ksm_module(monkeypatch, _LifecycleKsmCommand, owned_app_uids=(APP_UID,))
    provider = _provider(params)

    provider.ksm_app_remove(APP_UID, purge=True, force=True)

    assert _LifecycleKsmCommand.remove_calls == [
        {"app_name_or_uid": APP_UID, "purge": True, "force": True}
    ]
    assert params.sync_calls == 2


def test_ksm_app_share_update_calls_commander_update_app_share(monkeypatch) -> None:
    params = _owned_params()
    _LifecycleKsmCommand.reset()
    _install_fake_ksm_module(monkeypatch, _LifecycleKsmCommand, owned_app_uids=(APP_UID,))
    provider = _provider(params)

    provider.ksm_app_share_update(APP_UID, [REC_UID], editable=True)

    assert _LifecycleKsmCommand.update_share_calls == [
        {
            "secret_uids": [REC_UID],
            "app_name_or_uid": APP_UID,
            "is_editable": True,
        }
    ]
    assert params.sync_calls == 2


def test_apply_ksm_plan_deletes_app_and_updates_share(monkeypatch) -> None:
    from keeper_manifest.providers._commander_handlers import _ksm_helpers

    params = _owned_params()
    _LifecycleKsmCommand.reset()
    _install_fake_ksm_module(monkeypatch, _LifecycleKsmCommand, owned_app_uids=(APP_UID,))
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(_ksm_helpers, "_ksm_save_sidecar_markers", lambda *_a, **_kw: False)
    provider = _provider(params)
    changes = [
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="share:keeper-ksm:apps:app.api:keeper-vault:records:rec.db",
            resource_type="ksm_record_share",
            title="app -> rec",
            keeper_uid=f"{APP_UID}|{REC_UID}",
            before={"editable": False},
            after={"editable": True},
        ),
        Change(
            kind=ChangeKind.DELETE,
            uid_ref="app.api",
            resource_type="ksm_app",
            title="API Service",
            keeper_uid=APP_UID,
            before={"uid_ref": "app.api", "name": "API Service"},
        ),
    ]

    outcomes = provider.apply_ksm_plan(Plan("ksm", changes, []))

    assert [outcome.action for outcome in outcomes] == ["update", "delete"]
    assert _LifecycleKsmCommand.update_share_calls[0]["secret_uids"] == [REC_UID]
    assert _LifecycleKsmCommand.update_share_calls[0]["is_editable"] is True
    assert _LifecycleKsmCommand.remove_calls[0]["app_name_or_uid"] == APP_UID


def test_apply_ksm_plan_token_create_requires_commander_v18(monkeypatch) -> None:
    params = FakeKeeperParams()
    _LifecycleKsmCommand.reset()
    _install_fake_ksm_module(monkeypatch, _LifecycleKsmCommand)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(commander_cli, "_supports_secrets_manager_token_add", lambda: False)
    provider = _provider(params)
    changes = [
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="tok.api",
            resource_type="ksm_token",
            title="tok",
            keeper_uid="",
            before={},
            after={"app_uid_ref": "keeper-ksm:apps:APP_UID"},
        ),
    ]
    with pytest.raises(CapabilityError) as excinfo:
        provider.apply_ksm_plan(Plan("ksm", changes, []))
    assert "secrets-manager token add" in (excinfo.value.next_action or "")


def test_apply_ksm_plan_token_create_v18_invokes_token_add(monkeypatch) -> None:
    """A v18 capability probe alone cannot authorize the unbound subprocess route."""
    params = FakeKeeperParams()
    _LifecycleKsmCommand.reset()
    _install_fake_ksm_module(monkeypatch, _LifecycleKsmCommand)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(commander_cli, "_supports_secrets_manager_token_add", lambda: True)
    provider = _provider(params)
    argv_calls: list[list[str]] = []

    def fake_run_cmd(argv: list[str]) -> str:
        argv_calls.append(list(argv))
        return ""

    provider._run_cmd = fake_run_cmd  # type: ignore[method-assign]
    changes = [
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="tok.api",
            resource_type="ksm_token",
            title="tok",
            keeper_uid="",
            before={},
            after={"app_uid_ref": "keeper-ksm:apps:APP_UID"},
        ),
    ]
    with pytest.raises(CapabilityError, match="no verified UID-bound native mutation route"):
        provider.apply_ksm_plan(Plan("ksm", changes, []))
    assert argv_calls == []


def test_apply_ksm_plan_record_share_create_calls_add_app_share(monkeypatch) -> None:
    params = _owned_params()
    _LifecycleKsmCommand.reset()
    _install_fake_ksm_module(monkeypatch, _LifecycleKsmCommand, owned_app_uids=(APP_UID,))
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    provider = _provider(params)
    changes = [
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="share:keeper-ksm:apps:app.api:keeper-vault:records:rec.db",
            resource_type="ksm_record_share",
            title="app -> rec",
            keeper_uid="",
            before={},
            after={
                "app_uid_ref": f"keeper-ksm:apps:{APP_UID}",
                "record_uid_ref": f"keeper-vault:records:{REC_UID}",
                "editable": True,
            },
        ),
    ]
    outcomes = provider.apply_ksm_plan(Plan("ksm", changes, []))
    assert outcomes[0].action == "create"
    assert _LifecycleKsmCommand.share_calls == [
        {
            "secret_uids": [REC_UID],
            "app_name_or_uid": APP_UID,
            "is_editable": True,
        }
    ]
