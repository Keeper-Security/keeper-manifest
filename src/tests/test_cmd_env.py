from __future__ import annotations

from click.testing import CliRunner

import keeper_manifest.cli.cmd_env as cmd_env
from keeper_manifest.cli.main import main

UID = "AbCdEfGhIjKlMnOpQrStUv"


def test_env_masks_values_by_default(tmp_path) -> None:
    manifest = tmp_path / "env.yaml"
    manifest.write_text(
        f"""
schema: ai-token.v1
name: env-test
env:
  DB_PASSWORD:
    password_ksm_ref: {UID}
""",
        encoding="utf-8",
    )

    result = CliRunner().invoke(main, ["env", "--manifest", str(manifest)])

    assert result.exit_code == 0, result.output
    assert "DB_PASSWORD=********" in result.output
    assert UID not in result.output


def test_env_reveal_shows_values(tmp_path, monkeypatch) -> None:
    manifest = tmp_path / "env.yaml"
    manifest.write_text(
        f"""
schema: ai-token.v1
name: env-test
env:
  - name: API_TOKEN
    value_ksm_ref: {UID}
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(cmd_env, "resolve_ksm_value", lambda _notation: "actual-secret")

    result = CliRunner().invoke(
        main,
        ["--provider", "commander", "env", "--manifest", str(manifest), "--reveal"],
    )

    assert result.exit_code == 0, result.output
    assert "WARNING: --reveal prints sensitive values" in result.output
    assert "API_TOKEN=actual-secret" in result.output


def test_env_export_format(tmp_path, monkeypatch) -> None:
    manifest = tmp_path / "env.yaml"
    manifest.write_text(
        f"""
schema: ai-token.v1
name: env-test
env:
  - name: API_TOKEN
    value_ksm_ref: {UID}
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(cmd_env, "resolve_ksm_value", lambda _notation: "two words")

    result = CliRunner().invoke(
        main,
        ["--provider", "commander", "env", "--manifest", str(manifest), "--reveal", "--export"],
    )

    assert result.exit_code == 0, result.output
    assert "export API_TOKEN='two words'" in result.output
