"""Offline tests for Commander PAM rotation readback wiring."""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import click
import pytest

import keeper_manifest.providers._commander_mixins.rotation as rotation_mixin
from keeper_manifest.cli.main import _build_rotation_policy_changes
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.metadata import encode_marker, serialize_marker
from keeper_manifest.core.models_rotation import RotationPolicyManifestV1
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.mock import MockProvider

cli_main = importlib.import_module("keeper_manifest.cli.main")


def _build_cli_plan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    manifest_text: str,
    provider: object,
):
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(manifest_text)
    monkeypatch.setattr(cli_main, "_make_provider", lambda *args, **kwargs: provider)
    with click.Context(cli_main.main) as ctx:
        cli_main.dispatch_main(ctx, "commander", None)
        return cli_main._build_plan(ctx, manifest_path, allow_delete=False)


def _marker(uid_ref: str) -> dict[str, object]:
    return {
        "type": "text",
        "label": "keeper_declarative_manager",
        "value": [
            serialize_marker(
                encode_marker(
                    uid_ref=uid_ref,
                    manifest="customer-prod",
                    resource_type="pamUser",
                )
            )
        ],
    }


def _manifest() -> dict[str, object]:
    return {
        "version": "1",
        "name": "customer-prod",
        "resources": [
            {
                "uid_ref": "res.db",
                "type": "pamDatabase",
                "title": "db-prod",
                "users": [
                    {
                        "uid_ref": "usr.db",
                        "type": "pamUser",
                        "title": "db-user",
                        "rotation_settings": {
                            "rotation": "general",
                            "enabled": "on",
                            "schedule": {"type": "CRON", "cron": "30 18 * * *"},
                            "password_complexity": "32,5,5,5,5",
                        },
                    },
                    {"uid_ref": "usr.admin", "type": "pamUser", "title": "admin-user"},
                ],
            }
        ],
    }


def test_mock_provider_discover_rotation_policies_returns_empty_dict() -> None:
    provider = MockProvider()

    assert (
        provider.discover_rotation_policies(
            {
                "schema": "rotation-policy.v1",
                "name": "empty",
                "policies": [],
            }
        )
        == {}
    )


def test_discover_rotation_policies_parses_rotation_info_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = object()
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    calls: list[tuple[object, dict[str, object]]] = []

    class FakePAMRouterGetRotationInfo:
        def execute(self, params_arg: object, **kwargs: object) -> str:
            calls.append((params_arg, kwargs))
            return json.dumps(
                {
                    "status": "RRS_ONLINE",
                    "ready_to_rotate": True,
                    "disabled": False,
                    "schedule_type": "manual",
                    "pam_config_uid": "CFG_UID",
                }
            )

    monkeypatch.setitem(
        __import__("sys").modules,
        "keepercommander.commands.discoveryrotation",
        type(
            "FakeDiscoveryRotationModule",
            (),
            {"PAMRouterGetRotationInfo": FakePAMRouterGetRotationInfo},
        )(),
    )
    monkeypatch.setattr(rotation_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    manifest = RotationPolicyManifestV1.model_validate(
        {
            "schema": "rotation-policy.v1",
            "name": "rot",
            "policies": [
                {
                    "name": "manual",
                    "applies_to": ["USER_UID"],
                    "schedule": {"type": "manual"},
                }
            ],
        }
    )

    live = provider.discover_rotation_policies(manifest)

    assert calls == [(params, {"record_uid": "USER_UID", "format": "json"})]
    assert live["USER_UID"]["status"] == "RRS_ONLINE"
    assert live["USER_UID"]["pam_config_uid"] == "CFG_UID"


def test_rotation_policy_diff_noops_when_readback_matches() -> None:
    manifest = RotationPolicyManifestV1.model_validate(
        {
            "schema": "rotation-policy.v1",
            "name": "rot",
            "policies": [
                {
                    "name": "manual",
                    "applies_to": ["USER_UID"],
                    "schedule": {"type": "manual"},
                }
            ],
        }
    )

    changes = _build_rotation_policy_changes(
        manifest,
        {
            "USER_UID": {
                "record_uid_ref": "USER_UID",
                "enabled": False,
                "schedule_type": "ON_DEMAND",
            }
        },
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.NOOP
    assert changes[0].reason == "no drift"


def test_plan_uses_rotation_policy_discover_snapshot(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class Provider:
        def discover_rotation_policies(self, manifest_source: object) -> dict[str, object]:
            assert isinstance(manifest_source, RotationPolicyManifestV1)
            return {
                "USER_UID": {
                    "record_uid_ref": "USER_UID",
                    "enabled": False,
                    "schedule_type": "ON_DEMAND",
                }
            }

        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

    plan = _build_cli_plan(
        monkeypatch,
        tmp_path,
        """
schema: rotation-policy.v1
name: rot
policies:
  - name: manual
    applies_to:
      - USER_UID
    schedule:
      type: manual
""",
        Provider(),
    )

    assert len(plan.changes) == 1
    assert plan.changes[0].kind is ChangeKind.NOOP


def test_get_pam_rotation_state_calls_record_uid_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda _bin: "/usr/bin/keeper",
    )
    monkeypatch.setattr(commander_cli, "_supports_rotation_info_json", lambda: True)
    calls: list[list[str]] = []

    def fake_run(self: CommanderCliProvider, args: list[str]) -> str:
        calls.append(args)
        return json.dumps(
            [
                {
                    "record_uid": "USER_UID",
                    "rotation_profile": "general",
                    "enabled": True,
                    "schedule": {"type": "CRON", "cron": "30 18 * * *"},
                    "password_complexity": "32,5,5,5,5",
                }
            ]
        )

    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", fake_run)
    provider = CommanderCliProvider(folder_uid="folder-uid")

    assert provider._get_pam_rotation_state("USER_UID") == {
        "rotation": "general",
        "enabled": "on",
        "schedule": {"type": "CRON", "cron": "30 18 * * *"},
        "password_complexity": "32,5,5,5,5",
    }
    assert calls == [["pam", "rotation", "info", "--record-uid", "USER_UID", "--format", "json"]]


def test_discover_populates_rotation_settings_on_nested_pam_user(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda _bin: "/usr/bin/keeper",
    )
    monkeypatch.setattr(commander_cli, "_supports_rotation_info_json", lambda: True)
    calls: list[list[str]] = []

    def fake_run(self: CommanderCliProvider, args: list[str]) -> str:
        calls.append(args)
        if args == ["ls", "folder-uid", "--format", "json"]:
            return json.dumps(
                [
                    {
                        "type": "record",
                        "uid": "USER_UID",
                        "name": "db-user",
                        "details": "Type: pamUser, Description: ...",
                    },
                    {
                        "type": "record",
                        "uid": "ADMIN_UID",
                        "name": "admin-user",
                        "details": "Type: pamUser, Description: ...",
                    },
                ]
            )
        if args == ["get", "USER_UID", "--format", "json"]:
            return json.dumps(
                {
                    "record_uid": "USER_UID",
                    "title": "db-user",
                    "type": "pamUser",
                    "fields": [],
                    "custom": [_marker("usr.db")],
                }
            )
        if args == ["get", "ADMIN_UID", "--format", "json"]:
            return json.dumps(
                {
                    "record_uid": "ADMIN_UID",
                    "title": "admin-user",
                    "type": "pamUser",
                    "fields": [],
                    "custom": [_marker("usr.admin")],
                }
            )
        if args == ["pam", "rotation", "info", "--record-uid", "USER_UID", "--format", "json"]:
            return json.dumps(
                {
                    "rotations": [
                        {
                            "recordUid": "USER_UID",
                            "rotationSettings": {
                                "rotation": "general",
                                "enabled": "on",
                                "schedule": {"type": "CRON", "cron": "30 18 * * *"},
                                "passwordComplexity": "32,5,5,5,5",
                            },
                        }
                    ]
                }
            )
        raise AssertionError(f"unexpected command: {args}")

    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", fake_run)
    provider = CommanderCliProvider(folder_uid="folder-uid", manifest_source=_manifest())
    provider._manifest_name = None
    from tests.test_pam_scaffold_safety import _install_pam_discovery_scope, _node

    _install_pam_discovery_scope(
        monkeypatch, provider, [_node("folder-uid", "Personal PAM records")]
    )

    records = provider.discover()

    by_uid = {record.keeper_uid: record for record in records}
    assert by_uid["USER_UID"].payload["rotation_settings"] == {
        "rotation": "general",
        "enabled": "on",
        "schedule": {"type": "CRON", "cron": "30 18 * * *"},
        "password_complexity": "32,5,5,5,5",
    }
    assert "rotation_settings" not in by_uid["ADMIN_UID"].payload
    assert [
        "pam",
        "rotation",
        "info",
        "--record-uid",
        "USER_UID",
        "--format",
        "json",
    ] in calls


def test_get_pam_rotation_state_v17_returns_empty_without_cli(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Commander without JSON rotation info readback skips subprocess."""
    provider = CommanderCliProvider.__new__(CommanderCliProvider)

    def boom(*_args: object, **_kwargs: object) -> str:
        raise AssertionError("_run_cmd must not run when rotation JSON is unavailable")

    monkeypatch.setattr(commander_cli, "_supports_rotation_info_json", lambda: False)
    provider._run_cmd = boom  # type: ignore[method-assign]

    assert provider._get_pam_rotation_state("rec-uid-a") == {}


def test_get_pam_rotation_state_capability_calls_pam_rotation_info(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    calls: list[list[str]] = []

    def fake_run_cmd(args: list[str]) -> str:
        calls.append(args)
        return json.dumps([{"record_uid": "rec-uid-b", "rotation": "lab-profile"}])

    monkeypatch.setattr(commander_cli, "_supports_rotation_info_json", lambda: True)
    provider._run_cmd = fake_run_cmd  # type: ignore[method-assign]

    out = provider._get_pam_rotation_state("rec-uid-b")

    assert calls == [
        ["pam", "rotation", "info", "--record-uid", "rec-uid-b", "--format", "json"],
    ]
    assert out == {"rotation": "lab-profile"}


def test_rotation_readback_rows_prefers_nested_rotations_list() -> None:
    """``pam rotation list`` often wraps rows in a rotations array."""
    data = {
        "rotations": [
            {"record_uid": "u1", "rotation": "ignored"},
            {"recordUid": "u2", "rotation_profile": "db-profile"},
        ]
    }
    rows = commander_cli._rotation_readback_rows(data)
    assert len(rows) == 2
    assert rows[1].get("recordUid") == "u2"


def test_rotation_settings_from_readback_selects_matching_row_only() -> None:
    """Readback payloads may contain multiple rotations; filtering must match UID."""
    data = [
        {"record_uid": "other", "rotation": "foreign"},
        {
            "record_uid": "target",
            "enabled": False,
            "password_complexity": "16,4,4,4,4",
        },
    ]
    got = commander_cli._rotation_settings_from_readback(data, uid="target")
    assert "rotation" not in got
    assert got.get("enabled") == "off"
    assert got["password_complexity"] == "16,4,4,4,4"


def test_rotation_info_json_shape_maps_disabled_and_manual_schedule() -> None:
    data = {
        "disabled": False,
        "schedule_type": "manual",
        "password_complexity": "20,5,5,5,5",
    }

    assert commander_cli._rotation_settings_from_readback(data, uid="target") == {
        "enabled": "on",
        "schedule": {"type": "on-demand"},
        "password_complexity": "20,5,5,5,5",
    }


def test_rotation_readback_flat_mapping_becomes_singleton_row_list() -> None:
    """A single-object JSON body should still yield one parseable mapping row."""
    flat = {"record_uid": "solo", "rotation": "minimal"}
    rows = commander_cli._rotation_readback_rows(flat)
    assert rows == [flat]


# ---------------------------------------------------------------------------
# RRS_* status enum mapping (regression for Commander runtime-state field)
# ---------------------------------------------------------------------------


def test_rotation_enabled_rrs_no_rotation_maps_to_off() -> None:
    """Commander returns status=RRS_NO_ROTATION when rotation is not configured.

    The readback must yield enabled='off', not the raw enum string, so that the
    diff engine produces a human-readable comparison ('off' vs 'on') instead of
    an opaque string ('rrs_no_rotation' vs 'on').
    """
    from keeper_manifest.providers._commander.rotation import _rotation_enabled_value

    assert _rotation_enabled_value("RRS_NO_ROTATION") == "off"
    assert _rotation_enabled_value("rrs_no_rotation") == "off"
    assert _rotation_enabled_value("rrs_offline") == "off"
    assert _rotation_enabled_value("rrs_disabled") == "off"
    assert _rotation_enabled_value("rrs_failed") == "off"


def test_rotation_enabled_rrs_online_maps_to_on() -> None:
    from keeper_manifest.providers._commander.rotation import _rotation_enabled_value

    assert _rotation_enabled_value("RRS_ONLINE") == "on"
    assert _rotation_enabled_value("rrs_online") == "on"
    assert _rotation_enabled_value("rrs_success") == "on"


def test_rotation_enabled_unknown_rrs_variant_maps_to_off() -> None:
    """Unknown rrs_* enum variants are treated conservatively as off."""
    from keeper_manifest.providers._commander.rotation import _rotation_enabled_value

    assert _rotation_enabled_value("rrs_some_future_state") == "off"


def test_rotation_settings_from_readback_rrs_status_only() -> None:
    """When Commander only returns status=RRS_NO_ROTATION (no explicit enabled
    field), the observed enabled value must be 'off', not the raw enum string.
    """
    data = {"record_uid": "uid1", "status": "RRS_NO_ROTATION"}
    result = commander_cli._rotation_settings_from_readback(data, uid="uid1")
    assert result.get("enabled") == "off"


def test_diff_normalize_rotation_enabled_rrs_values() -> None:
    """_normalize_rotation_enabled must map RRS_* enum strings consistently."""
    from keeper_manifest.core.diff import _normalize_rotation_enabled

    assert _normalize_rotation_enabled("rrs_no_rotation") == "off"
    assert _normalize_rotation_enabled("RRS_NO_ROTATION") == "off"
    assert _normalize_rotation_enabled("rrs_online") == "on"
    assert _normalize_rotation_enabled("RRS_ONLINE") == "on"
    assert _normalize_rotation_enabled("rrs_unknown_future") == "off"


def test_rotation_settings_equivalent_rrs_offline_vs_desired_on_shows_drift() -> None:
    """RRS_NO_ROTATION readback (mapped to 'off') must NOT be equivalent to
    desired enabled='on' - the diff engine should flag this as drift.
    """
    from keeper_manifest.core.diff import _rotation_settings_equivalent

    observed = {"enabled": "off"}
    desired = {"enabled": "on", "schedule": {"type": "CRON", "cron": "0 3 * * 0"}}
    assert not _rotation_settings_equivalent(observed, desired)


def test_rotation_settings_equivalent_rrs_online_matches_desired_on() -> None:
    """RRS_ONLINE (mapped to 'on') with matching schedule must be equivalent to
    desired enabled='on' with the same schedule.
    """
    from keeper_manifest.core.diff import _rotation_settings_equivalent

    observed = {"enabled": "on", "schedule": {"type": "CRON", "cron": "0 3 * * 0"}}
    desired = {"enabled": "on", "schedule": {"type": "CRON", "cron": "0 3 * * 0"}}
    assert _rotation_settings_equivalent(observed, desired)
