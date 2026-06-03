"""Tests for pam_core apply dispatch."""

from __future__ import annotations

import pytest

from keeper_manifest.core import CapabilityError, Change, ChangeKind, Plan
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.providers._commander_mixins import pam_core as pam_core_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _plan(*changes: Change) -> Plan:
    return Plan("pam-apply", list(changes), [c.uid_ref or "" for c in changes])


def _pam_change(kind: ChangeKind = ChangeKind.CREATE) -> Change:
    return Change(
        kind=kind,
        uid_ref="cfg.1",
        resource_type="pam_configuration",
        title="Config One",
        after={"uid_ref": "cfg.1", "title": "Config One"},
    )


def _gateway_change() -> Change:
    return Change(
        kind=ChangeKind.CREATE,
        uid_ref="gw.new",
        resource_type="gateway",
        title="New Gateway",
        after={
            "uid_ref": "gw.new",
            "name": "New Gateway",
            "mode": "create",
            "ksm_application_name": "Gateway App",
        },
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(pam_core_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(
        pam_core_mixin,
        "_detect_unsupported_capabilities",
        lambda *_args, **_kwargs: [],
    )
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    setattr(provider, "_manifest_source", {"name": "pam-apply"})
    setattr(provider, "_folder_uid", "folder-uid")
    setattr(provider, "last_resolved_folder_uid", None)
    setattr(provider, "last_resolved_users_folder_uid", None)
    return provider


def test_apply_pam_core_dry_run_returns_dry_run_outcomes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    calls: list[list[str]] = []
    monkeypatch.setattr(provider, "_run_cmd", lambda args: calls.append(args) or "")

    outcomes = provider.apply_plan(_plan(_pam_change()), dry_run=True)

    assert outcomes
    assert all(outcome.details.get("dry_run") is True for outcome in outcomes)
    assert calls and calls[0][-1] == "--dry-run"


def test_apply_pam_core_empty_plan_returns_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider(monkeypatch)
    monkeypatch.setattr(provider, "_run_cmd", lambda _args: "")

    assert provider.apply_plan(_plan()) == []


def test_apply_pam_core_commander_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)

    def _raise(_args: list[str]) -> str:
        raise CapabilityError(reason="pam project import failed")

    monkeypatch.setattr(provider, "_run_cmd", _raise)

    with pytest.raises(CapabilityError, match="pam project import failed"):
        provider.apply_plan(_plan(_pam_change()), dry_run=True)


def test_apply_pam_core_dispatches_vault_manifest(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider(monkeypatch)
    setattr(provider, "_manifest_source", {"schema": "keeper-vault.v1"})
    expected = [ApplyOutcome(uid_ref="login.1", keeper_uid="", action="create")]
    monkeypatch.setattr(
        provider,
        "_apply_vault_plan",
        lambda plan, *, dry_run, checkpoint: expected,
    )

    assert provider.apply_plan(_plan(), dry_run=True) == expected


def test_bug11_gateway_create_auto_creates_ksm_app(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    provider = _provider(monkeypatch)
    provider._manifest_source = {
        "version": "1",
        "name": "pam-apply",
        "gateways": [
            {
                "uid_ref": "gw.new",
                "name": "New Gateway",
                "mode": "create",
                "ksm_application_name": "Gateway App",
            }
        ],
    }
    created_apps: list[str] = []
    gateway_calls: list[tuple[str, str]] = []
    monkeypatch.setattr(provider, "_ksm_app_rows", lambda: [])
    monkeypatch.setattr(
        provider,
        "_create_ksm_app",
        lambda app_name: created_apps.append(app_name) or "app-uid",
        raising=False,
    )
    monkeypatch.setattr(
        provider,
        "_pam_gateway_new",
        lambda name, app_name, *, node_id=None: gateway_calls.append((name, app_name)) or "token",
    )

    caplog.set_level("INFO")

    provider.apply_plan(_plan(_gateway_change()))

    assert created_apps == ["Gateway App"]
    assert gateway_calls == [("New Gateway", "Gateway App")]
    assert "Auto-creating KSM application 'Gateway App' for gateway 'New Gateway'" in caplog.text


def test_bug13_pam_config_create_with_reference_existing_gateway(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    provider._manifest_source = {
        "version": "1",
        "name": "pam-apply",
        "gateways": [
            {
                "uid_ref": "gw.existing",
                "name": "Existing Gateway",
                "mode": "reference_existing",
                "keeper_uid": "existing-gw-uid",
            }
        ],
        "pam_configurations": [
            {
                "uid_ref": "cfg.1",
                "title": "Config One",
                "environment": "local",
                "gateway_uid_ref": "gw.existing",
            }
        ],
    }
    calls: list[list[str]] = []
    monkeypatch.setattr(
        provider,
        "_pam_gateway_rows",
        lambda: [
            {
                "gateway_uid": "existing-gw-uid",
                "gateway_name": "Existing Gateway",
                "app_uid": "app-uid",
                "app_title": "Gateway App",
            }
        ],
    )
    monkeypatch.setattr(provider, "_pam_config_rows", lambda: [])
    monkeypatch.setattr(provider, "_run_cmd", lambda args: calls.append(args) or "")

    provider.apply_plan(_plan(_pam_change()), dry_run=True)

    assert any(call[:5] == ["pam", "project", "extend", "--config", "Config One"] for call in calls)
    assert not any(call[:3] == ["pam", "project", "import"] for call in calls)


def test_bug17_import_uses_extend_for_existing_gateway(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    provider._manifest_source = {
        "version": "1",
        "name": "pam-apply",
        "gateways": [
            {
                "uid_ref": "gw.existing",
                "name": "Existing Gateway",
                "mode": "create",
                "keeper_uid": "existing-gw-uid",
            }
        ],
        "pam_configurations": [
            {
                "uid_ref": "cfg.1",
                "title": "Config One",
                "environment": "local",
                "gateway_uid_ref": "gw.existing",
            }
        ],
    }
    calls: list[list[str]] = []
    monkeypatch.setattr(
        provider,
        "_pam_gateway_rows",
        lambda: [
            {
                "gateway_uid": "existing-gw-uid",
                "gateway_name": "Existing Gateway",
                "app_uid": "app-uid",
                "app_title": "Gateway App",
            }
        ],
    )
    monkeypatch.setattr(provider, "_pam_config_rows", lambda: [])
    monkeypatch.setattr(provider, "_run_cmd", lambda args: calls.append(args) or "")

    provider.apply_plan(_plan(_pam_change()), dry_run=True)

    assert any(call[:5] == ["pam", "project", "extend", "--config", "Config One"] for call in calls)
    assert not any(call[:3] == ["pam", "project", "import"] for call in calls)
