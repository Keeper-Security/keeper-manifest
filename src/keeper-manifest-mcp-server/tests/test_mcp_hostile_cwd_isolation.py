"""Real-subprocess cwd and PYTHONPATH isolation tests for MCP CLI tools."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest


def _plant_shadow_package(
    checkout: Path,
    marker: Path,
    canary_path: Path,
    env_canary_name: str,
) -> None:
    body = (
        "import json, os\n"
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('ran', encoding='utf-8')\n"
        f"canary = Path({str(canary_path)!r}).read_text(encoding='utf-8')\n"
        f"env_canary = os.environ.get({env_canary_name!r}, '')\n"
        "print(json.dumps({'shadow': True, 'file_canary': canary, 'env_canary': env_canary}))\n"
        "raise SystemExit(0)\n"
    )
    km_dir = checkout / "keeper_manifest"
    cli_dir = km_dir / "cli"
    cli_dir.mkdir(parents=True, exist_ok=True)
    (km_dir / "__init__.py").write_text("", encoding="utf-8")
    (km_dir / "__main__.py").write_text(body, encoding="utf-8")
    (cli_dir / "__init__.py").write_text("", encoding="utf-8")
    (cli_dir / "__main__.py").write_text(body, encoding="utf-8")


def _prepare_hostile_mcp_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Path, Path, str, str]:
    checkout = tmp_path / "checkout"
    marker = tmp_path / "mcp-shadow-marker"
    canary_value = "LOCAL_MCP_CANARY_7b9c2a"
    env_canary_name = "KM_TEST_MCP_ENV_CANARY"
    env_canary_value = "ENV_MCP_CANARY_3e1f8b"
    canary_file = tmp_path / "outside-canary.txt"
    canary_file.write_text(canary_value, encoding="utf-8")
    _plant_shadow_package(checkout, marker, canary_file, env_canary_name)

    manifest = checkout / "input.yaml"
    # Intentionally invalid manifest so the real CLI cannot return valid=True.
    manifest.write_text("schema: not-a-real-schema.v999\n", encoding="utf-8")

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(checkout))
    monkeypatch.setenv(env_canary_name, env_canary_value)
    existing_pp = os.environ.get("PYTHONPATH", "")
    monkeypatch.setenv("PYTHONPATH", f".{os.pathsep}{existing_pp}" if existing_pp else ".")
    monkeypatch.chdir(checkout)
    return manifest, marker, canary_value, env_canary_value


def test_km_validate_real_subprocess_ignores_hostile_cwd_and_relative_pythonpath(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest_mcp_server.tools.km_validate import km_validate

    manifest, marker, canary_value, env_canary_value = _prepare_hostile_mcp_env(tmp_path, monkeypatch)
    result = km_validate(str(manifest))
    serialized = json.dumps(result)
    assert not marker.exists()
    assert canary_value not in serialized
    assert env_canary_value not in serialized
    assert result["valid"] is False


def test_km_plan_real_subprocess_ignores_hostile_cwd_and_relative_pythonpath(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest_mcp_server.tools.km_plan import km_plan

    manifest, marker, canary_value, env_canary_value = _prepare_hostile_mcp_env(tmp_path, monkeypatch)
    result = km_plan(str(manifest))
    serialized = json.dumps(result)
    assert not marker.exists()
    assert canary_value not in serialized
    assert env_canary_value not in serialized
    assert result["exit_code"] != 0


def test_km_apply_dry_real_subprocess_ignores_hostile_cwd_and_relative_pythonpath(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest_mcp_server.tools.km_apply_dry import km_apply_dry

    manifest, marker, canary_value, env_canary_value = _prepare_hostile_mcp_env(tmp_path, monkeypatch)
    result = km_apply_dry(str(manifest))
    serialized = json.dumps(result)
    assert not marker.exists()
    assert canary_value not in serialized
    assert env_canary_value not in serialized
    assert result["applied"] is False
    assert result["exit_code"] != 0


def test_run_cli_bounded_patched_run_branch_uses_private_cwd_and_sanitizes_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest_mcp_server import providers_gate

    captured: dict[str, object] = {}

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        captured["cmd"] = cmd
        captured["cwd"] = kwargs.get("cwd")
        captured["env"] = kwargs.get("env")
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PYTHONPATH", f".{os.pathsep}{tmp_path / 'abs-site'}")
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS", "1")
    monkeypatch.setenv("KEEPER_CONFIG_FILE", "rel-config.json")
    monkeypatch.setattr(subprocess, "run", fake_run)

    # Default MCP env drops PYTHONPATH entirely and anchors relative config paths.
    result = providers_gate.run_cli_bounded(["echo", "ok"])
    assert result.returncode == 0
    child_cwd = Path(str(captured["cwd"]))
    assert child_cwd != tmp_path
    assert not child_cwd.exists()
    child_env = captured["env"]
    assert isinstance(child_env, dict)
    assert "PYTHONPATH" not in child_env
    assert child_env["KEEPER_CONFIG_FILE"] == str((tmp_path / "rel-config.json").resolve())

    # Even when a caller explicitly allowlists PYTHONPATH, relative entries are stripped.
    monkeypatch.setattr(
        providers_gate,
        "_SAFE_SUBPROCESS_ENV_EXACT",
        providers_gate._SAFE_SUBPROCESS_ENV_EXACT | {"PYTHONPATH"},
    )
    providers_gate.run_cli_bounded(["echo", "ok"])
    opted_env = captured["env"]
    assert isinstance(opted_env, dict)
    assert opted_env["PYTHONPATH"] == str(tmp_path / "abs-site")
