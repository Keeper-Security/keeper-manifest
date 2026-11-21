"""Regression tests for WI-10 (Python): MCP version pin and packaged capability-gap audit."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from click.testing import CliRunner
from packaging.requirements import Requirement
from packaging.version import Version

import keeper_manifest
from keeper_manifest.cli import main as cli


def _repo_root() -> Path:
    return Path(keeper_manifest.__file__).resolve().parents[2]


def test_pyproject_mcp_server_pin_matches_workspace_version() -> None:
    root = _repo_root()
    root_doc = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    mcp_doc = tomllib.loads(
        (root / "src" / "keeper-manifest-mcp-server" / "pyproject.toml").read_text(encoding="utf-8")
    )

    root_version = Version(str(root_doc["project"]["version"]))
    mcp_version = Version(str(mcp_doc["project"]["version"]))

    mcp_extras = [
        Requirement(dep)
        for dep in root_doc["project"]["optional-dependencies"]["mcp"]
        if Requirement(dep).name == "keeper-manifest-mcp-server"
    ]
    assert len(mcp_extras) == 1
    assert "<0.2.0" not in str(mcp_extras[0])
    assert mcp_version in mcp_extras[0].specifier

    core_deps = [
        Requirement(dep)
        for dep in mcp_doc["project"]["dependencies"]
        if Requirement(dep).name == "keeper-manifest"
    ]
    assert len(core_deps) == 1
    assert root_version in core_deps[0].specifier


def test_audit_capability_gap_succeeds_when_scripts_is_poisoned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for mod_name in list(sys.modules):
        if mod_name == "scripts" or mod_name.startswith("scripts."):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)
    monkeypatch.setitem(sys.modules, "scripts", None)  # type: ignore[arg-type]
    monkeypatch.setitem(sys.modules, "scripts.coverage", None)  # type: ignore[arg-type]
    monkeypatch.setitem(
        sys.modules,
        "scripts.coverage.capability_audit",
        None,  # type: ignore[arg-type]
    )

    runner = CliRunner()
    res = runner.invoke(cli, ["audit", "capability-gap", "--format", "json"])
    assert res.exit_code in (0, 5), f"unexpected exit {res.exit_code}: {res.exception!r}"
    assert not isinstance(res.exception, ModuleNotFoundError)

    rows = json.loads(res.stdout)
    assert isinstance(rows, list)
    assert len(rows) >= 50
    for row in rows:
        assert set(row.keys()) == {"family", "method", "source_file", "status"}
        assert str(row["method"]).startswith("discover_")
        assert row["status"] in {"live", "stub", "not-implemented", "unknown"}
        assert row["source_file"] != "<unknown>"
        assert str(row["source_file"]).endswith(".py")


def test_audit_capability_gap_subprocess_wheel_layout_without_repo_root(
    tmp_path: Path,
) -> None:
    pkg_src = Path(keeper_manifest.__file__).resolve().parent
    site_pkgs = tmp_path / "site-packages"
    site_pkgs.mkdir(parents=True)
    shutil.copytree(pkg_src, site_pkgs / "keeper_manifest")
    isolated_cwd = tmp_path / "empty_cwd"
    isolated_cwd.mkdir()

    py_parts = [str(site_pkgs)]
    pinned_cmd = Path("/private/tmp/km-pinned-commander-ff5baded")
    if pinned_cmd.is_dir():
        py_parts.append(str(pinned_cmd))

    env = {k: v for k, v in os.environ.items() if k not in {"PYTHONPATH", "PYTHONHOME"}}
    env["PYTHONPATH"] = os.pathsep.join(py_parts)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    proc = subprocess.run(
        [sys.executable, "-m", "keeper_manifest", "audit", "capability-gap", "--format", "json"],
        cwd=isolated_cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert "ModuleNotFoundError" not in proc.stderr
    assert "No module named 'scripts'" not in proc.stderr
    assert proc.returncode in (0, 5), proc.stderr
    rows = json.loads(proc.stdout)
    assert len(rows) >= 50
    for row in rows:
        src_file = str(row["source_file"])
        assert src_file != "<unknown>"
        assert src_file.startswith("keeper_manifest/")
        assert src_file.endswith(".py")
