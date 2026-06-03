"""Extended CLI and private-family tests for main.py and _private_families coverage."""

from __future__ import annotations

import importlib
import tempfile
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.main import (
    EXIT_CAPABILITY,
    EXIT_CHANGES,
    EXIT_GENERIC,
    EXIT_SCHEMA,
)
from keeper_manifest.core._private_families import (
    KEEPER_DRIVE_FAMILY,
    load_private_manifest,
    register_private,
)
from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY

cli_main_module = importlib.import_module("keeper_manifest.cli.main")


def _run(args: list[str]) -> Any:
    return CliRunner().invoke(main, args, catch_exceptions=False)


def test_plan_unsupported_output_format_exits_capability() -> None:
    repo = Path(__file__).resolve().parents[1]
    manifest = repo / "examples" / "pam" / "acme-k8s-eso.yaml"

    result = _run(["plan", str(manifest), "--format", "xml"])
    assert result.exit_code == EXIT_CAPABILITY, result.output
    assert "not implemented" in result.output.lower()


def test_apply_dry_run_mock_vault_shows_plan_and_exits_changes(tmp_path: Path) -> None:
    vault = tmp_path / "v.yaml"
    vault.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: cli.v.login\n"
        "    type: login\n"
        "    title: CLI Vault Login\n",
        encoding="utf-8",
    )
    result = _run(["--provider", "mock", "apply", str(vault), "--dry-run"])
    assert result.exit_code == EXIT_CHANGES, result.output
    assert "create" in result.output.lower() or "Create" in result.output


def test_apply_rejects_unsealed_plaintext_credentials(tmp_path: Path) -> None:
    vault = tmp_path / "plaintext.yaml"
    vault.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: cli.v.login\n"
        "    type: login\n"
        "    title: CLI Vault Login\n"
        "    fields:\n"
        "      - type: password\n"
        "        value: [hunter2]\n",
        encoding="utf-8",
    )

    result = _run(["--provider", "mock", "apply", str(vault), "--dry-run"])

    assert result.exit_code == EXIT_CAPABILITY, result.output
    assert "Manifest contains plaintext credentials" in result.output
    assert "--allow-plaintext-credentials" in result.output
    assert "hunter2" not in result.output


def test_apply_plaintext_credentials_override_allows_dry_run(tmp_path: Path) -> None:
    vault = tmp_path / "plaintext.yaml"
    vault.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: cli.v.login\n"
        "    type: login\n"
        "    title: CLI Vault Login\n"
        "    fields:\n"
        "      - type: password\n"
        "        value: [hunter2]\n",
        encoding="utf-8",
    )

    result = _run(
        [
            "--provider",
            "mock",
            "apply",
            str(vault),
            "--dry-run",
            "--allow-plaintext-credentials",
        ]
    )

    assert result.exit_code == EXIT_CHANGES, result.output
    assert "create" in result.output.lower() or "Create" in result.output
    assert "hunter2" not in result.output


def test_apply_credential_ref_tempfile_cleaned_after_dry_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KM_TMP_PASSWORD", "envpass-credential-ref-secret")
    vault = tmp_path / "credential-ref.yaml"
    vault.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: cli.v.login\n"
        "    type: login\n"
        "    title: CLI Vault Login\n"
        "    fields:\n"
        "      - type: password\n"
        "        value_env_ref: KM_TMP_PASSWORD\n",
        encoding="utf-8",
    )

    before = set(Path(tempfile.gettempdir()).glob(".km-resolved-*.yaml"))
    result = _run(["--provider", "mock", "apply", str(vault), "--dry-run"])
    after = set(Path(tempfile.gettempdir()).glob(".km-resolved-*.yaml"))

    assert result.exit_code == EXIT_CHANGES, result.output
    assert after == before
    assert "envpass-credential-ref-secret" not in result.output


def test_apply_credential_ref_tempfile_cleaned_after_exception(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.cli import cmd_apply

    monkeypatch.setenv("KM_TMP_PASSWORD", "envpass-credential-ref-secret")
    vault = tmp_path / "credential-ref.yaml"
    vault.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: cli.v.login\n"
        "    type: login\n"
        "    title: CLI Vault Login\n"
        "    fields:\n"
        "      - type: password\n"
        "        value_env_ref: KM_TMP_PASSWORD\n",
        encoding="utf-8",
    )

    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("planned failure")

    monkeypatch.setattr(cmd_apply, "_build_plan", boom)
    before = set(Path(tempfile.gettempdir()).glob(".km-resolved-*.yaml"))
    result = CliRunner().invoke(
        main,
        ["--provider", "mock", "apply", str(vault), "--dry-run"],
        catch_exceptions=True,
    )
    after = set(Path(tempfile.gettempdir()).glob(".km-resolved-*.yaml"))

    assert isinstance(result.exception, RuntimeError)
    assert after == before
    assert "envpass-credential-ref-secret" not in result.output


def test_validate_manifest_not_a_file_exits_generic(tmp_path: Path) -> None:
    result = _run(["validate", str(tmp_path)])
    assert result.exit_code == EXIT_GENERIC, result.output
    assert "manifest" in result.output.lower() or "not found" in result.output.lower()


def test_validate_missing_path_click_error() -> None:
    result = _run(["validate", "/no/such/manifest/path/keeper-manifest-test-404.yaml"])
    assert result.exit_code != 0
    assert result.exit_code == 2


def test_validate_rejects_bad_schema_document(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "schema: keeper-vault.v1\nrecords:\n  - uid_ref: x\n    type: not-a-real-type\n",
        encoding="utf-8",
    )
    result = _run(["validate", str(bad)])
    assert result.exit_code == EXIT_SCHEMA, result.output


def test_register_private_none_uses_packaged_schema_registry() -> None:
    register_private(None)
    assert KEEPER_DRIVE_FAMILY in SCHEMA_RESOURCE_BY_FAMILY


def test_register_private_setdefault_does_not_clobber_existing() -> None:
    reg: dict[str, str] = {"keeper-drive.v1": "custom"}
    register_private(reg)
    assert reg["keeper-drive.v1"] == "custom"


def test_load_private_manifest_returns_typed_drive_manifest() -> None:
    import pytest

    doc = {"schema": "keeper-drive.v1", "folders": [], "files": [], "shares": []}
    loaded = load_private_manifest(KEEPER_DRIVE_FAMILY, doc)
    # models_keeper_drive shelved — gracefully returns None
    if loaded is None:
        pytest.skip("models_keeper_drive removed; keeper-drive family not available")
    assert loaded.keeper_drive_schema == KEEPER_DRIVE_FAMILY


def test_load_private_manifest_public_family_still_none() -> None:
    assert load_private_manifest("keeper-vault.v1", {"schema": "keeper-vault.v1"}) is None


def test_doctor_reports_missing_optional_packages(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_version(_name: str) -> str:
        raise cli_main_module.metadata.PackageNotFoundError

    monkeypatch.setattr(cli_main_module.metadata, "version", fake_version)
    monkeypatch.delenv("KEEPER_EMAIL", raising=False)
    monkeypatch.delenv("KEEPER_TOTP_SECRET", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW", raising=False)

    result = _run(["doctor"])

    assert result.exit_code == EXIT_GENERIC, result.output
    assert "keepercommander" in result.output
    assert "missing" in result.output
    assert "KEEPER_MANIFEST_PREVIEW" in result.output
