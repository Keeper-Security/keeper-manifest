"""Characterization tests for the current CLI main.py seams."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any

import click
from click.testing import CliRunner

cli_main = importlib.import_module("keeper_manifest.cli.main")


def _run(args: list[str]) -> Any:
    return CliRunner().invoke(cli_main.main, args, catch_exceptions=False)


def _vault_manifest(tmp_path: Path) -> Path:
    path = tmp_path / "vault.yaml"
    path.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: rec.login\n"
        "    type: login\n"
        "    title: Login\n",
        encoding="utf-8",
    )
    return path


def test_help_lists_current_lazy_registered_subcommands() -> None:
    result = _run(["--help"])

    assert result.exit_code == cli_main.EXIT_OK
    assert set(cli_main.main.commands) == {
        "adopt",
        "apply",
        "audit",
        "audit-refs",
        "bootstrap-ksm",
        "bundle",
        "ci-check",
        "diff",
        "discover",
        "doctor",
        "drift-watch",
        "env",
        "export",
        "generate-compose",
        "generate-k8s-externalsecret",
        "generate-workflow",
        "history",
        "import",
        "keeper-run",
        "ksm-ref",
        "live-smoke",
        "mcp",
        "migrate",
        "orient",
        "orphan-detect",
        "panic-revoke",
        "plan",
        "pre-commit",
        "pull",
        "refusal",
        "rehearse-report",
        "report",
        "rotation-coverage",
        "run",
        "scan",
        "shim-info",
        "snapshot",
        "spiffe-verify",
        "staleness-report",
        "state",
        "validate",
        "verify",
    }
    for command in cli_main.main.commands:
        assert command in result.output


def test_validate_json_current_raw_payload_shape(tmp_path: Path) -> None:
    manifest = _vault_manifest(tmp_path)

    result = _run(["--provider", "mock", "validate", str(manifest), "--json"])

    assert result.exit_code == cli_main.EXIT_OK, result.output
    payload = json.loads(result.output)
    assert payload == {
        "ok": True,
        "family": "keeper-vault.v1",
        "mode": "vault_offline",
        "manifest_path": str(manifest),
        "stages_completed": [
            "json_schema",
            "semantic_rules",
            "typed_model",
            "uid_ref_graph",
        ],
        "uid_ref_count": 1,
        "online": False,
    }
    # Current behavior is a raw command payload, not the documented envelope.
    assert {"schema", "command", "tenant_hash"}.isdisjoint(payload)


def test_plan_json_exit_codes_and_summary_keys_for_changed_and_clean_mock(
    tmp_path: Path,
) -> None:
    manifest = _vault_manifest(tmp_path)

    changed = _run(["--provider", "mock", "plan", str(manifest), "--json"])
    clean = _run(
        [
            "--provider",
            "mock",
            "plan",
            str(manifest),
            "--state-from",
            str(manifest),
            "--json",
        ]
    )

    assert changed.exit_code == cli_main.EXIT_CHANGES, changed.output
    changed_payload = json.loads(changed.output)
    assert changed_payload["manifest_name"] == "vault"
    assert changed_payload["summary"] == {
        "create": 1,
        "update": 0,
        "delete": 0,
        "conflict": 0,
        "noop": 0,
        "skip": 0,
    }
    assert changed_payload["order"] == ["rec.login"]
    assert changed_payload["changes"][0]["kind"] == "create"
    assert changed_payload["schema"] == "keeper-plan-result.v1"
    assert {"command", "tenant_hash"}.isdisjoint(changed_payload)

    assert clean.exit_code == cli_main.EXIT_OK, clean.output
    clean_payload = json.loads(clean.output)
    assert clean_payload["schema"] == "keeper-plan-result.v1"
    assert {"command", "tenant_hash"}.isdisjoint(clean_payload)
    assert clean_payload["summary"] == {
        "create": 0,
        "update": 0,
        "delete": 0,
        "conflict": 0,
        "noop": 1,
        "skip": 0,
    }
    assert clean_payload["changes"][0]["kind"] == "noop"
    assert clean_payload["changes"][0]["keeper_uid"] == "49f50c24f3a95e46ac0374"


def test_diff_current_text_renderer_exit_codes_for_changed_and_clean_mock(
    tmp_path: Path,
) -> None:
    manifest = _vault_manifest(tmp_path)

    changed = _run(["--provider", "mock", "diff", str(manifest)])
    clean = _run(
        [
            "--provider",
            "mock",
            "diff",
            str(manifest),
            "--state-from",
            str(manifest),
        ]
    )

    assert changed.exit_code == cli_main.EXIT_CHANGES, changed.output
    assert "Running with mock provider" in changed.output
    assert "Diff for vault" in changed.output
    assert "create" in changed.output
    assert "Login" in changed.output

    assert clean.exit_code == cli_main.EXIT_OK, clean.output
    assert "Running with mock provider" in clean.output
    assert clean.output.rstrip().endswith("Diff for vault")


def test_load_plan_context_current_vault_bundle_shape(tmp_path: Path) -> None:
    manifest = _vault_manifest(tmp_path)
    with click.Context(cli_main.main) as ctx:
        cli_main.dispatch_main(ctx, "mock", None)
        bundle = cli_main._load_plan_context(ctx, manifest)

    assert bundle.manifest_name == "vault"
    assert bundle.vault is not None
    assert bundle.pam is None
    assert bundle.order == ["rec.login"]
    assert bundle.live == []
    assert bundle.provider.__class__.__name__ == "MockProvider"
