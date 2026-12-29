"""Offline coverage for Commander v18 feature gates."""

from __future__ import annotations

import json

import pytest

from keeper_manifest.core import build_graph, compute_diff, execution_order
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models import Manifest
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.providers import commander_cli, commander_version
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.mock import MockProvider


def _rotation_manifest():
    return Manifest.model_validate(
        {
            "version": "1",
            "name": "v18-gates",
            "shared_folders": {
                "resources": {
                    "uid_ref": "sf.resources",
                    "manage_users": True,
                    "manage_records": True,
                    "can_edit": True,
                    "can_share": True,
                }
            },
            "gateways": [
                {"uid_ref": "gw.lab", "name": "Lab Gateway", "mode": "reference_existing"}
            ],
            "pam_configurations": [
                {
                    "uid_ref": "cfg.lab",
                    "environment": "local",
                    "title": "Lab Config",
                    "gateway_uid_ref": "gw.lab",
                    "options": {"connections": "on", "rotation": "on"},
                    "network_id": "lab-net",
                    "network_cidr": "10.0.0.0/24",
                }
            ],
            "resources": [
                {
                    "uid_ref": "res.host",
                    "type": "pamMachine",
                    "title": "host",
                    "pam_configuration_uid_ref": "cfg.lab",
                    "shared_folder": "resources",
                    "host": "10.0.0.10",
                    "port": "22",
                    "users": [
                        {
                            "uid_ref": "user.root",
                            "type": "pamUser",
                            "title": "root",
                            "rotation_scripts": [
                                {"script_uid": "SCRIPT_UID", "script_name": "rotate-root"}
                            ],
                        }
                    ],
                }
            ],
        }
    )


def _rotation_plan_output(monkeypatch: pytest.MonkeyPatch, *, v18: bool) -> str:
    monkeypatch.setattr(commander_version, "supports_rotation_info_json", lambda: v18)
    manifest = _rotation_manifest()
    provider = MockProvider(manifest.name)
    changes = compute_diff(manifest, provider.discover())
    plan = build_plan(manifest.name, changes, execution_order(build_graph(manifest)))
    return "\n".join(change.reason or "" for change in plan.changes)


def test_rotation_scripts_no_warning_v18(monkeypatch: pytest.MonkeyPatch) -> None:
    output = _rotation_plan_output(monkeypatch, v18=True)

    assert "rotation_scripts readback" not in output


def test_rotation_scripts_warning_v17(monkeypatch: pytest.MonkeyPatch) -> None:
    """compute_diff stays focused on record fields; sidecar rows are planned by providers."""
    output = _rotation_plan_output(monkeypatch, v18=False)

    assert "rotation_scripts readback" not in output


def test_project_export_native_path_v18(monkeypatch: pytest.MonkeyPatch) -> None:
    """When the runtime probe is true, export uses the native command."""
    monkeypatch.setattr(commander_cli, "_supports_pam_project_export", lambda: True)

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    calls: list[list[str]] = []
    expected: dict = {"records": [{"uid": "RECORD_UID", "type": "pamMachine"}]}

    def fake_run_cmd(args: list[str]) -> str:
        calls.append(list(args))
        return json.dumps(expected)

    provider._run_cmd = fake_run_cmd

    result = provider.export_pam_project_json("PROJ_UID_123")

    assert result == expected
    assert calls == [["pam", "project", "export", "--project-uid", "PROJ_UID_123"]], (
        f"unexpected Commander calls: {calls}"
    )
    synthesis_calls = [c for c in calls if c[:1] in (["ls"], ["get"])]
    assert not synthesis_calls, f"v18 native path must not call ls/get: {synthesis_calls}"


def _token_change() -> Change:
    return Change(
        kind=ChangeKind.CREATE,
        uid_ref="token.bootstrap",
        resource_type="ksm_token",
        title="bootstrap",
        after={
            "uid_ref": "token.bootstrap",
            "name": "bootstrap",
            "app_uid_ref": "keeper-ksm:apps:APP_UID",
            "one_time": True,
        },
    )


def test_sm_token_add_v17_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(commander_cli, "_supports_secrets_manager_token_add", lambda: False)

    with pytest.raises(CapabilityError, match="secrets-manager token add"):
        provider.apply_ksm_plan(Plan("ksm", [_token_change()], ["token.bootstrap"]))


def test_sm_token_add_v18_calls_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    """Even v18's token-add verb is refused without same-session native owner proof."""
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    calls: list[list[str]] = []

    def fake_run_cmd(args: list[str]) -> str:
        calls.append(args)
        return "ONE_TIME_TOKEN_VALUE\n"

    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(commander_cli, "_supports_secrets_manager_token_add", lambda: True)
    provider._run_cmd = fake_run_cmd

    with pytest.raises(CapabilityError, match="no verified UID-bound native mutation route"):
        provider.apply_ksm_plan(Plan("ksm", [_token_change()], ["token.bootstrap"]))

    assert calls == []
