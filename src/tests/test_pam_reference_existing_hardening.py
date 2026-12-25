"""Wave 13 PAM reference_existing hardening regressions."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from keeper_manifest.cli.main import main as cli_main
from keeper_manifest.core import compute_diff
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.metadata import encode_marker, serialize_marker
from keeper_manifest.core.models import Manifest
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _reference_existing_manifest(uid: str = "missing-config-uid") -> dict[str, Any]:
    return {
        "version": "1",
        "name": "customer-prod",
        "pam_configurations": [
            {
                "uid_ref": "cfg.existing",
                "mode": "reference_existing",
                "title": "Existing Config",
                "keeper_uid": uid,
            }
        ],
    }


def test_bug15_reference_existing_uid_validation(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """Mock stays offline; Commander plan health warns on missing keeper_uid."""
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        """
version: "1"
name: customer-prod
pam_configurations:
  - uid_ref: cfg.existing
    mode: reference_existing
    title: Existing Config
    keeper_uid: missing-config-uid
""",
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        cli_main,
        ["plan", str(manifest_path), "--provider", "mock", "--json"],
        catch_exceptions=False,
    )

    assert result.exit_code == 0, result.output
    assert "does not exist in the live tenant" not in result.output

    monkeypatch.setattr(
        CommanderCliProvider,
        "_pam_config_rows",
        lambda self: [],
    )
    provider = CommanderCliProvider(
        folder_uid="folder-uid",
        manifest_source=_reference_existing_manifest(),
    )

    reasons = provider.unsupported_capabilities(provider._manifest_source)

    assert reasons == [
        "reference_existing config 'Existing Config' specifies keeper_uid "
        "'missing-config-uid' which does not exist in the live tenant. "
        "Plan will fail at apply."
    ]


def test_bug33_folder_lookup_uses_uid_not_name(
    monkeypatch: Any,
) -> None:
    """Cached resources folder UID drives re-plan; manifest-name lookup is skipped."""
    manifest_source: dict[str, Any] = {
        "version": "1",
        "name": "manifest-name",
        "pam_configurations": [
            {
                "uid_ref": "cfg.existing",
                "mode": "reference_existing",
                "title": "Existing Config",
                "keeper_uid": "cfg-uid",
            }
        ],
        "resources": [
            {
                "uid_ref": "prod-machine",
                "type": "pamMachine",
                "title": "machine-prod",
                "pam_configuration_uid_ref": "cfg.existing",
            }
        ],
    }
    provider = CommanderCliProvider(folder_uid=None, manifest_source=manifest_source)
    provider._manifest_name = "manifest-name"
    provider.last_resolved_folder_uid = "resources-folder"
    provider._folder_uid = None
    from tests.test_commander_cli import _install_owned_pam_scaffold

    _install_owned_pam_scaffold(monkeypatch, project_name="manifest-name")

    def _must_not_name_lookup(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("cached UID must be used before name lookup")

    monkeypatch.setattr(provider, "_resolve_pam_config_by_keeper_uid", _must_not_name_lookup)
    monkeypatch.setattr(provider, "_resolve_project_resources_folder", _must_not_name_lookup)

    def fake_run_cmd(args: list[str]) -> str:
        if args == ["ls", "resources-folder", "--format", "json"]:
            return json.dumps(
                [
                    {
                        "type": "record",
                        "uid": "machine-uid",
                        "name": "machine-prod",
                        "details": "Type: pamMachine, Description: ...",
                    }
                ]
            )
        if args == ["get", "machine-uid", "--format", "json"]:
            marker = encode_marker(
                uid_ref="prod-machine",
                manifest="manifest-name",
                resource_type="pamMachine",
            )
            return json.dumps(
                {
                    "record_uid": "machine-uid",
                    "title": "machine-prod",
                    "type": "pamMachine",
                    "fields": [],
                    "custom": [
                        {
                            "label": "keeper_declarative_manager",
                            "value": [serialize_marker(marker)],
                        }
                    ],
                }
            )
        raise AssertionError(f"unexpected command: {args}")

    monkeypatch.setattr(provider, "_run_cmd", fake_run_cmd)

    live = provider.discover()
    manifest = Manifest.model_validate(manifest_source)
    changes = compute_diff(manifest, live, manifest_name="manifest-name")

    assert provider._folder_uid == "resources-folder"
    assert not [change for change in changes if change.kind is ChangeKind.CREATE]


def test_bug34_gateway_list_with_mc_context(
    monkeypatch: Any,
) -> None:
    """target_mc wraps gateway list in MC context and caches per target."""
    provider = CommanderCliProvider(
        folder_uid="folder-uid",
        manifest_source={"version": "1", "name": "customer-prod", "target_mc": 329108},
    )
    mc_params = object()
    switch_calls: list[str | int] = []
    params_seen: list[object] = []

    def fake_with_mc_context(mc: str | int, fn: Any) -> Any:
        switch_calls.append(mc)
        return fn(mc_params)

    def fake_rows_with_params(params: object) -> list[dict[str, str]]:
        params_seen.append(params)
        return [
            {
                "gateway_uid": "gw-mc",
                "gateway_name": "MC Gateway",
                "app_uid": "app-mc",
                "app_title": "MC Gateway App",
                "status": "ONLINE",
            }
        ]

    monkeypatch.setattr(provider, "_with_mc_context", fake_with_mc_context)
    monkeypatch.setattr(provider, "_pam_gateway_rows_with_params", fake_rows_with_params)

    rows = provider._pam_gateway_rows()
    cached_rows = provider._pam_gateway_rows()

    assert rows == cached_rows
    assert rows[0]["gateway_uid"] == "gw-mc"
    assert switch_calls == [329108]
    assert params_seen == [mc_params]
    assert getattr(provider, "_pam_gateway_rows_cache_329108") == rows
