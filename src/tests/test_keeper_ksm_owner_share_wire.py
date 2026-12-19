"""Owner sharing refuses unsafe routes; app create requires native owner proof."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest
from keepercommander.commands.ksm import KSMCommand
from keepercommander.params import RecordOwner

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_ksm import KSM_FAMILY, KsmManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander_handlers import ksm
from keeper_manifest.providers._commander_mixins.ksm import _KsmMixin

APP = "AAAAAAAAAAAAAAAAAAAAAA"
SECRET = "SHOULD_NOT_APPEAR"  # pragma: allowlist secret


class _Provider(_KsmMixin):
    def __init__(self) -> None:
        self._ksm_app_rows_cache = None
        self._params = SimpleNamespace(record_cache={}, record_owner_cache={})
        self.get_params_calls = 0
        self.run_cmd_calls: list[list[str]] = []
        self.marker_calls: list[str] = []

    def _get_keeper_params(self) -> Any:
        self.get_params_calls += 1
        return self._params

    def _with_keeper_session_refresh(self, fn: Any) -> Any:
        return fn()

    def _run_cmd(self, args: list[str]) -> str:
        self.run_cmd_calls.append(args)
        raise AssertionError("No subprocess route is authorized")

    def _write_marker(self, uid: str, marker: Any) -> bool:
        self.marker_calls.append(uid)
        return True

    def _vault_record_ref_for_uid(self, uid: str) -> Any:
        return None


@pytest.fixture
def native(monkeypatch: pytest.MonkeyPatch) -> Any:
    provider = _Provider()
    calls: list[str] = []

    def add(params: Any, name: str, *, format_type: str) -> str:
        assert params is provider._params
        assert format_type == "json"
        calls.append("add")
        params.record_cache[APP] = {
            "record_uid": APP,
            "version": 5,
            "data_unencrypted": json.dumps({"type": "app", "title": name}).encode(),
        }
        params.record_owner_cache[APP] = RecordOwner(True, b"self")
        return json.dumps({"app_uid": APP})

    def share(*args: Any, **kwargs: Any) -> None:
        calls.append("share")
        print(SECRET)

    command = SimpleNamespace(
        add_new_v5_app=add, share_app=share, get_app_record=KSMCommand.get_app_record
    )
    monkeypatch.setattr(ksm, "_ksm_command", lambda: command)
    monkeypatch.setattr(
        ksm, "_commander_api_or_none", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    return provider, command, calls


def _plan(owner: str | None) -> Plan:
    after: dict[str, Any] = {"name": "Owned App", "scopes": [], "allowed_ips": []}
    if owner is not None:
        after["owner_user_uid_ref"] = owner
    return Plan(
        "ksm-test",
        [
            Change(
                uid_ref="keeper-ksm:apps:owned-app",
                resource_type="ksm_app",
                kind=ChangeKind.CREATE,
                title="Owned App",
                after=after,
            )
        ],
        [],
    )


@pytest.mark.parametrize("has_share", [False, True])
def test_owner_share_plan_refuses_before_app_create(
    native: Any, has_share: bool, capsys: Any, caplog: Any
) -> None:
    provider, command, calls = native
    if not has_share:
        del command.share_app
    with pytest.raises(CapabilityError, match="no verified same-session native route") as exc:
        provider.apply_ksm_plan(
            _plan("admin@example.com"),
            manifest=KsmManifestV1.model_validate({"schema": KSM_FAMILY}),
        )
    assert calls == provider.marker_calls == provider.run_cmd_calls == []
    assert provider.get_params_calls == 0
    assert provider._params.record_cache == {}
    assert capsys.readouterr() == ("", "")
    assert SECRET not in str(exc.value) + caplog.text


def test_app_create_without_owner_share_uses_native_generated_uid(native: Any) -> None:
    provider, _, calls = native
    results = provider.apply_ksm_plan(_plan(None))
    assert calls == ["add"]
    assert provider.marker_calls == [APP]
    assert provider.run_cmd_calls == []
    assert len(results) == 1
    assert results[0].action == "create"
    assert results[0].keeper_uid == APP
    assert results[0].details["marker_written"] is True


@pytest.mark.parametrize("plan_route", [False, True])
def test_owner_share_dry_run_never_calls_commander(native: Any, plan_route: bool) -> None:
    provider, _, calls = native
    if plan_route:
        results = provider.apply_ksm_plan(_plan("admin@example.com"), dry_run=True)
        assert len(results) == 1
        assert results[0].details["dry_run"] is True
    else:
        result = provider._apply_ksm_app_owner_share(APP, "admin@example.com", dry_run=True)
        assert result.status == "noop"
        assert "dry-run" in result.details["message"]
    assert calls == provider.marker_calls == provider.run_cmd_calls == []
    assert provider.get_params_calls == 0


@pytest.mark.parametrize("has_share", [False, True])
def test_owner_share_email_refuses_without_sdk_or_secret_output(
    native: Any, has_share: bool, capsys: Any, caplog: Any
) -> None:
    provider, command, calls = native
    if not has_share:
        del command.share_app
    with pytest.raises(
        CapabilityError, match="no verified same-session native mutation route"
    ) as exc:
        provider._apply_ksm_app_owner_share(APP, "power-user@corp.example")
    assert calls == provider.run_cmd_calls == []
    assert provider.get_params_calls == 0
    assert capsys.readouterr() == ("", "")
    assert SECRET not in str(exc.value) + caplog.text


def test_owner_share_unresolved_uid_ref_still_skips(native: Any) -> None:
    provider, _, calls = native
    result = provider._apply_ksm_app_owner_share(APP, "bootstrap:admins:corp-user")
    assert result.status == "skipped"
    assert "uid_ref" in result.details["message"]
    assert calls == provider.run_cmd_calls == []
    assert provider.get_params_calls == 0
