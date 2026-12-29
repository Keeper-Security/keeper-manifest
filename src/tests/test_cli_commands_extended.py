"""Additional CLI coverage for keeper_manifest.cli.main command bodies."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.main import (
    EXIT_CHANGES,
    EXIT_CONFLICT,
    EXIT_GENERIC,
    EXIT_OK,
)
from keeper_manifest.core import (
    build_graph,
    build_plan,
    compute_diff,
    execution_order,
    load_manifest,
)
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.providers import MockProvider

cli_main_module = importlib.import_module("keeper_manifest.cli.main")


def _run(args: list[str]) -> Any:
    return CliRunner().invoke(main, args, catch_exceptions=False)


# ---------------------------------------------------------------------------
# apply
# ---------------------------------------------------------------------------


def test_apply_dry_run_mock_provider_exits_changes_when_live_empty(
    minimal_manifest_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = load_manifest(minimal_manifest_path)
    provider = MockProvider(manifest.name)
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: provider)

    result = _run(
        [
            "--provider",
            "mock",
            "apply",
            str(minimal_manifest_path),
            "--dry-run",
            "--allow-plaintext-credentials",
        ]
    )
    assert result.exit_code == EXIT_CHANGES, result.output
    assert "create" in result.output.lower() or "Create" in result.output


def test_apply_dry_run_mock_exits_ok_when_manifest_matches_live(
    minimal_manifest_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = load_manifest(minimal_manifest_path)
    provider = MockProvider(manifest.name)
    graph = build_graph(manifest)
    order = execution_order(graph)
    provider.apply_plan(
        build_plan(manifest.name, compute_diff(manifest, provider.discover()), order)
    )
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: provider)

    result = _run(
        [
            "--provider",
            "mock",
            "apply",
            str(minimal_manifest_path),
            "--dry-run",
            "--allow-plaintext-credentials",
        ]
    )
    assert result.exit_code == EXIT_OK, result.output


def test_apply_dry_run_conflict_exit_code_four(
    minimal_manifest_path: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest_copy = tmp_path / minimal_manifest_path.name
    manifest_copy.write_text(minimal_manifest_path.read_text(encoding="utf-8"), encoding="utf-8")
    manifest = load_manifest(manifest_copy)
    provider = MockProvider(manifest.name)
    provider.seed(
        [
            LiveRecord(
                keeper_uid="LIVE_UID",
                title="lab-linux-1",
                resource_type="pamMachine",
                marker={
                    **encode_marker(
                        uid_ref="acme-lab-linux1",
                        manifest=manifest.name,
                        resource_type="pamMachine",
                    ),
                    "manager": "someone-else",
                },
                payload={"title": "lab-linux-1"},
            )
        ]
    )
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: provider)

    result_dry = _run(
        [
            "--provider",
            "mock",
            "apply",
            str(manifest_copy),
            "--dry-run",
            "--allow-plaintext-credentials",
        ]
    )
    assert result_dry.exit_code == EXIT_CONFLICT, result_dry.output

    result_live = _run(
        [
            "--provider",
            "mock",
            "apply",
            str(manifest_copy),
            "--auto-approve",
            "--allow-plaintext-credentials",
        ],
    )
    assert result_live.exit_code == EXIT_CONFLICT, result_live.output
    assert "conflict" in result_live.output.lower()


def test_plan_json_conflict_summary_matches_apply_dry_run_exit(
    minimal_manifest_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = load_manifest(minimal_manifest_path)
    provider = MockProvider(manifest.name)
    provider.seed(
        [
            LiveRecord(
                keeper_uid="LIVE_UID",
                title="lab-linux-1",
                resource_type="pamMachine",
                marker={
                    **encode_marker(
                        uid_ref="acme-lab-linux1",
                        manifest=manifest.name,
                        resource_type="pamMachine",
                    ),
                    "manager": "someone-else",
                },
                payload={"title": "lab-linux-1"},
            )
        ]
    )
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: provider)

    result_json = _run(["--provider", "mock", "plan", str(minimal_manifest_path), "--json"])
    assert result_json.exit_code == EXIT_CONFLICT, result_json.output
    doc = json.loads(result_json.output.strip())
    assert doc["summary"]["conflict"] >= 1


def test_apply_clean_auto_approve_says_nothing_to_do(
    minimal_manifest_path: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest_copy = tmp_path / minimal_manifest_path.name
    manifest_copy.write_text(minimal_manifest_path.read_text(encoding="utf-8"), encoding="utf-8")
    manifest = load_manifest(manifest_copy)
    provider = MockProvider(manifest.name)
    graph = build_graph(manifest)
    order = execution_order(graph)
    provider.apply_plan(
        build_plan(manifest.name, compute_diff(manifest, provider.discover()), order)
    )
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: provider)

    result = _run(
        [
            "--provider",
            "mock",
            "apply",
            str(manifest_copy),
            "--auto-approve",
            "--allow-plaintext-credentials",
        ]
    )
    assert result.exit_code == EXIT_OK, result.output
    assert "nothing to do" in result.output.lower()


# ---------------------------------------------------------------------------
# diff
# ---------------------------------------------------------------------------


def test_diff_pam_mock_reports_changes_against_empty_live(minimal_manifest_path: Path) -> None:
    result = _run(["--provider", "mock", "diff", str(minimal_manifest_path)])
    assert result.exit_code == EXIT_CHANGES, result.output


def test_diff_pam_allow_delete_still_reports_creates_when_live_empty(
    minimal_manifest_path: Path,
) -> None:
    result = _run(["--provider", "mock", "diff", str(minimal_manifest_path), "--allow-delete"])
    assert result.exit_code == EXIT_CHANGES, result.output


def test_diff_vault_mock_shows_changes(tmp_path: Path) -> None:
    manifest = tmp_path / "vault.yaml"
    manifest.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: cli.v.login\n"
        "    type: login\n"
        "    title: CLI Vault Login\n",
        encoding="utf-8",
    )
    result = _run(["--provider", "mock", "diff", str(manifest)])
    assert result.exit_code == EXIT_CHANGES, result.output


# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# doctor / orient
# ---------------------------------------------------------------------------


def test_doctor_prints_core_checks() -> None:
    result = _run(["doctor"])
    assert result.exit_code in {EXIT_OK, EXIT_GENERIC}, result.output
    assert "Python version" in result.output
    assert "keepercommander" in result.output.lower()
    assert "keeper-manifest version" in result.output.lower()


def test_orient_prints_commands_and_agent_runbook() -> None:
    result = _run(["orient"])
    assert result.exit_code == EXIT_OK, result.output
    assert "validate" in result.output
    assert "plan" in result.output
    assert "docs/start/AGENT_RUNBOOK.md" in result.output


# ---------------------------------------------------------------------------
# validate --emit-canonical / --online
# ---------------------------------------------------------------------------


def test_validate_emit_canonical_text_prints_yaml_after_ok(minimal_manifest_path: Path) -> None:
    result = _run(["validate", str(minimal_manifest_path), "--emit-canonical"])
    assert result.exit_code == EXIT_OK, result.output
    lines = result.output.strip().splitlines()
    assert any(line.startswith("ok:") for line in lines)
    assert "acme-lab-minimal" in result.output


def test_validate_help_documents_exit_codes() -> None:
    result = _run(["validate", "--help"])

    assert result.exit_code == EXIT_OK, result.output
    assert "Exit codes:" in result.output
    assert "0  validation passed" in result.output
    assert "2  schema or typed-model validation failed" in result.output
    assert "3  reference error" in result.output
    assert "5  capability/provider error" in result.output


def test_validate_include_deep_merges_manifest_parts(tmp_path: Path) -> None:
    base = tmp_path / "base.yaml"
    overlay = tmp_path / "overlay.yaml"
    base.write_text(
        "\n".join(
            [
                "version: '1'",
                "name: split-lab",
                "shared_folders:",
                "  resources:",
                "    uid_ref: sf.resources",
                "    manage_users: true",
                "    manage_records: true",
                "    can_edit: true",
                "    can_share: true",
                "gateways:",
                "  - uid_ref: gw.main",
                "    name: Main Gateway",
                "    mode: reference_existing",
                "pam_configurations:",
                "  - uid_ref: cfg.main",
                "    environment: local",
                "    title: Main Config",
                "    gateway_uid_ref: gw.main",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    overlay.write_text(
        "\n".join(
            [
                "resources:",
                "  - uid_ref: machine.web",
                "    type: pamMachine",
                "    title: Web Machine",
                "    pam_configuration_uid_ref: cfg.main",
                "    shared_folder: resources",
                "    host: 192.0.2.10",
                "    port: '22'",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    result = _run(["validate", "--include", str(base), "--include", str(overlay)])

    assert result.exit_code == EXIT_OK, result.output
    assert "ok: split-lab" in result.output


def test_validate_emit_canonical_json_includes_canonical_yaml_key(
    minimal_manifest_path: Path,
) -> None:
    result = _run(["validate", str(minimal_manifest_path), "--json", "--emit-canonical"])
    assert result.exit_code == EXIT_OK, result.output
    data = json.loads(result.output.strip())
    assert data["ok"] is True
    assert "canonical_yaml" in data
    assert "acme-lab-minimal" in data["canonical_yaml"]


def test_validate_online_json_mock_provider_includes_diff_smoke(
    minimal_manifest_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = load_manifest(minimal_manifest_path)
    provider = MockProvider(manifest.name)
    provider.seed(
        [
            LiveRecord(
                keeper_uid="LIVE_GW_UID",
                title="Acme Lab Gateway",
                resource_type="gateway",
                payload={"name": "Acme Lab Gateway"},
                marker=None,
            )
        ]
    )
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: provider)

    result = _run(
        ["--provider", "mock", "validate", str(minimal_manifest_path), "--online", "--json"]
    )
    assert result.exit_code == EXIT_OK, result.output
    data = json.loads(result.output.strip())
    assert data["online"] is True
    assert "diff_smoke" in data["stages_completed"]


def test_plan_include_deep_merges_manifest_parts(tmp_path: Path) -> None:
    base = tmp_path / "base.yaml"
    overlay = tmp_path / "overlay.yaml"
    base.write_text(
        "\n".join(
            [
                "version: '1'",
                "name: split-lab",
                "shared_folders:",
                "  resources:",
                "    uid_ref: sf.resources",
                "    manage_users: true",
                "    manage_records: true",
                "    can_edit: true",
                "    can_share: true",
                "gateways:",
                "  - uid_ref: gw.main",
                "    name: Main Gateway",
                "    mode: reference_existing",
                "pam_configurations:",
                "  - uid_ref: cfg.main",
                "    environment: local",
                "    title: Main Config",
                "    gateway_uid_ref: gw.main",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    overlay.write_text(
        "\n".join(
            [
                "resources:",
                "  - uid_ref: machine.web",
                "    type: pamMachine",
                "    title: Web Machine",
                "    pam_configuration_uid_ref: cfg.main",
                "    shared_folder: resources",
                "    host: 192.0.2.10",
                "    port: '22'",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    result = _run(
        ["--provider", "mock", "plan", "--json", "--include", str(base), "--include", str(overlay)]
    )

    assert result.exit_code == EXIT_CHANGES, result.output
    data = json.loads(result.output)
    assert data["summary"]["create"] >= 2


# ---------------------------------------------------------------------------
# plan --provider commander
# ---------------------------------------------------------------------------


def test_plan_with_commander_provider_mocked_runs_discovery(
    minimal_manifest_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = MagicMock()
    fake.discover.return_value = []
    fake.unsupported_capabilities.return_value = []
    fake.check_tenant_bindings.return_value = []
    monkeypatch.setattr(cli_main_module, "CommanderCliProvider", lambda **kw: fake)

    result = _run(["plan", "--provider", "commander", str(minimal_manifest_path)])
    assert result.exit_code == EXIT_CHANGES, result.output
    fake.discover.assert_called()


def test_plan_commander_with_allow_delete_flag(
    minimal_manifest_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = MagicMock()
    fake.discover.return_value = []
    fake.unsupported_capabilities.return_value = []
    fake.check_tenant_bindings.return_value = []
    monkeypatch.setattr(cli_main_module, "CommanderCliProvider", lambda **kw: fake)

    result = _run(
        ["plan", "--provider", "commander", "--allow-delete", str(minimal_manifest_path)],
    )
    assert result.exit_code == EXIT_CHANGES, result.output
