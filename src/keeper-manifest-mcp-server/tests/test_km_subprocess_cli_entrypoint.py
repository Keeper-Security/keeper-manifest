"""Regression: Wave-2 tools must invoke `python -m keeper_manifest.cli`, not `.cli.main` (G-002)."""

from __future__ import annotations

import importlib
import subprocess
from types import SimpleNamespace


def test_km_validate_subprocess_uses_cli_module_not_main(monkeypatch, tmp_path) -> None:
    argv: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs):  # type: ignore[no-untyped-def]
        argv.append(list(cmd))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")
    monkeypatch.setattr(subprocess, "run", fake_run)
    mf = tmp_path / "minimal.yaml"
    mf.write_text("schema: keeper-vault.v1\nrecords: []\n")

    km_validate_mod = importlib.import_module("keeper_manifest_mcp_server.tools.km_validate")
    km_validate_mod.km_validate(str(mf))

    assert argv, "subprocess.run should have been invoked"
    cmd = argv[0]
    assert "keeper_manifest.cli.main" not in cmd
    i = cmd.index("-m")
    assert cmd[i + 1] == "keeper_manifest.cli"


def test_km_plan_subprocess_uses_cli_module_not_main(monkeypatch, tmp_path) -> None:
    argv: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs):  # type: ignore[no-untyped-def]
        argv.append(list(cmd))
        return SimpleNamespace(returncode=0, stdout="[]", stderr="")

    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")
    monkeypatch.setattr(subprocess, "run", fake_run)
    mf = tmp_path / "minimal.yaml"
    mf.write_text("schema: keeper-vault.v1\nrecords: []\n")

    km_plan_mod = importlib.import_module("keeper_manifest_mcp_server.tools.km_plan")
    km_plan_mod.km_plan(str(mf))

    assert argv
    cmd = argv[0]
    assert "keeper_manifest.cli.main" not in cmd
    i = cmd.index("-m")
    assert cmd[i + 1] == "keeper_manifest.cli"


def test_km_apply_dry_subprocess_uses_cli_module_not_main(monkeypatch, tmp_path) -> None:
    argv: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs):  # type: ignore[no-untyped-def]
        argv.append(list(cmd))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")
    monkeypatch.setattr(subprocess, "run", fake_run)
    mf = tmp_path / "minimal.yaml"
    mf.write_text("schema: keeper-vault.v1\nrecords: []\n")

    km_apply_dry_mod = importlib.import_module("keeper_manifest_mcp_server.tools.km_apply_dry")
    km_apply_dry_mod.km_apply_dry(str(mf))

    assert argv
    cmd = argv[0]
    assert "keeper_manifest.cli.main" not in cmd
    i = cmd.index("-m")
    assert cmd[i + 1] == "keeper_manifest.cli"
