"""Tests for ``keeper-manifest generate-compose``."""

from __future__ import annotations

import os
from pathlib import Path

import yaml
from click.testing import CliRunner

from keeper_manifest.cli import main


def _write_manifest(path: Path) -> None:
    path.write_text(
        """
schema: keeper-vault.v1
records:
  - uid_ref: db
    type: login
    title: DB
    fields:
      - type: password
        env_var: DATABASE_PASSWORD
        password_ksm_ref: UID_DB:password
  - uid_ref: api
    type: login
    title: API
    custom:
      - type: secret
        label: API key
        env_var: API_KEY
        value_ksm_ref: UID_API:secret:API key
""",
        encoding="utf-8",
    )


def test_generate_compose_creates_override_file(tmp_path: Path) -> None:
    manifest = tmp_path / "vault.yaml"
    output = tmp_path / "docker-compose.override.yml"
    _write_manifest(manifest)

    result = CliRunner().invoke(
        main,
        [
            "generate-compose",
            "--manifest",
            str(manifest),
            "--service",
            "web",
            "--output",
            str(output),
        ],
    )

    assert result.exit_code == 0, result.output
    data = yaml.safe_load(output.read_text(encoding="utf-8"))
    assert data["services"]["web"]["environment"] == {
        "API_KEY": "${API_KEY}",
        "DATABASE_PASSWORD": "${DATABASE_PASSWORD}",
    }


def test_generate_compose_inject_script_is_non_executable_owner_only(tmp_path: Path) -> None:
    manifest = tmp_path / "vault.yaml"
    output = tmp_path / "docker-compose.override.yml"
    _write_manifest(manifest)

    result = CliRunner().invoke(
        main,
        ["generate-compose", "--manifest", str(manifest), "--output", str(output)],
    )

    assert result.exit_code == 0, result.output
    script = tmp_path / "inject-secrets.sh"
    assert script.is_file()
    if os.name != "nt":
        assert not os.access(script, os.X_OK)
    assert 'eval "$(keeper-manifest env --export)"' not in script.read_text(encoding="utf-8")


def test_c2_12_generate_compose_inject_script_quotes_manifest_provider_and_passes_reveal(
    tmp_path: Path,
) -> None:
    import shlex

    pwned = tmp_path / "pwned_marker"
    tricky_dir = tmp_path / "dir space $(touch pwned_marker) 'quote'"
    tricky_dir.mkdir(parents=True)
    manifest = tricky_dir / "vault.yaml"
    output = tmp_path / "docker-compose.override.yml"
    _write_manifest(manifest)

    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "generate-compose",
            "--manifest",
            str(manifest),
            "--output",
            str(output),
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == 0, result.output
    script_text = (tmp_path / "inject-secrets.sh").read_text(encoding="utf-8")
    assert f"--manifest {shlex.quote(str(manifest))}" in script_text
    assert "--provider mock" in script_text
    assert "--export" in script_text
    assert "--reveal" in script_text  # documented in comment or flag

    reveal_res = CliRunner().invoke(
        main,
        [
            "generate-compose",
            "--provider",
            "commander",
            "--reveal",
            "--manifest",
            str(manifest),
            "--output",
            str(output),
        ],
        catch_exceptions=False,
    )
    assert reveal_res.exit_code == 0, reveal_res.output
    reveal_script = (tmp_path / "inject-secrets.sh").read_text(encoding="utf-8")
    assert "--provider commander" in reveal_script
    assert "--export --reveal" in reveal_script
    assert not pwned.exists()


def test_c1d_05_generate_compose_refuses_service_and_helper_argv_roundtrips_env(
    tmp_path: Path,
    monkeypatch,
) -> None:
    import shlex

    import keeper_manifest.cli.cmd_env as cmd_env

    manifest = tmp_path / "vault.yaml"
    _write_manifest(manifest)

    # 1. Explicit --provider service on generate-compose fails closed (exit 2) without writing files.
    out_explicit = tmp_path / "sub_explicit" / "docker-compose.override.yml"
    res_explicit = CliRunner().invoke(
        main,
        [
            "generate-compose",
            "--manifest",
            str(manifest),
            "--provider",
            "service",
            "--reveal",
            "--output",
            str(out_explicit),
        ],
    )
    assert res_explicit.exit_code == 2, res_explicit.output
    assert not out_explicit.exists()
    assert not (out_explicit.parent / "inject-secrets.sh").exists()

    # 2. Inherited root --provider service on generate-compose fails closed (exit 5) without writing files.
    out_inherited = tmp_path / "sub_inherited" / "docker-compose.override.yml"
    res_inherited = CliRunner().invoke(
        main,
        [
            "--provider",
            "service",
            "generate-compose",
            "--manifest",
            str(manifest),
            "--output",
            str(out_inherited),
        ],
    )
    assert res_inherited.exit_code == 5, res_inherited.output
    assert not out_inherited.exists()
    assert not (out_inherited.parent / "inject-secrets.sh").exists()

    # 3. Valid commander --reveal helper argv executes end-to-end against public env command.
    out_ok = tmp_path / "sub_ok" / "docker-compose.override.yml"
    res_ok = CliRunner().invoke(
        main,
        [
            "generate-compose",
            "--manifest",
            str(manifest),
            "--provider",
            "commander",
            "--reveal",
            "--output",
            str(out_ok),
        ],
    )
    assert res_ok.exit_code == 0, res_ok.output
    helper_text = (out_ok.parent / "inject-secrets.sh").read_text(encoding="utf-8")
    eval_lines = [ln for ln in helper_text.splitlines() if ln.startswith('eval "$(')]
    assert len(eval_lines) == 1
    inner_cmd = eval_lines[0][len('eval "$(') : -len(')"')]
    tokens = shlex.split(inner_cmd)
    assert tokens[0] == "keeper-manifest"

    monkeypatch.setattr(cmd_env, "resolve_ksm_value", lambda notation: f"resolved:{notation}")
    env_res = CliRunner().invoke(main, tokens[1:])
    assert env_res.exit_code == 0, env_res.output
    expected_api = "export API_KEY='resolved:UID_API:secret:API key'"  # pragma: allowlist secret
    assert expected_api in env_res.output
    assert "export DATABASE_PASSWORD=resolved:UID_DB:password" in env_res.output
