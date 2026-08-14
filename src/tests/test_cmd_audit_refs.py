from __future__ import annotations

from click.testing import CliRunner

import keeper_manifest.cli.cmd_audit_refs as cmd_audit_refs
from keeper_manifest.cli.main import main

UID = "AbCdEfGhIjKlMnOpQrStUv"


def test_audit_refs_detects_ksm_notation_in_env_file(tmp_path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(f"DB_PASSWORD=ksm://{UID}:password\n", encoding="utf-8")

    result = CliRunner().invoke(main, ["--provider", "mock", "audit-refs", str(tmp_path)])

    assert result.exit_code == 0, result.output
    assert UID in result.output
    assert "UNKNOWN" in result.output
    assert "use --provider commander to validate" in result.output


def test_audit_refs_reports_valid_uid(tmp_path, monkeypatch) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(f"password_ksm_ref: {UID}\n", encoding="utf-8")
    monkeypatch.setattr(cmd_audit_refs, "check_ksm_uid", lambda _uid: True)

    result = CliRunner().invoke(main, ["--provider", "commander", "audit-refs", str(tmp_path)])

    assert result.exit_code == 0, result.output
    assert f"{UID} VALID" in result.output


def test_audit_refs_reports_broken_uid(tmp_path, monkeypatch) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(f"value_ksm_ref: {UID}\n", encoding="utf-8")
    monkeypatch.setattr(cmd_audit_refs, "check_ksm_uid", lambda _uid: False)

    result = CliRunner().invoke(main, ["--provider", "commander", "audit-refs", str(tmp_path)])

    assert result.exit_code == 2, result.output
    assert f"{UID} BROKEN" in result.output
