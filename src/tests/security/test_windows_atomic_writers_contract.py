"""Cross-platform contract checks for atomic writers and PAM payload staging."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from typing import Any

import click
import pytest
from rich.console import Console

from keeper_manifest.cli import cmd_report
from keeper_manifest.core import path_guard
from keeper_manifest.core.adoption import engine as adopt_engine
from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli as commander_cli_mod
from keeper_manifest.providers import terraform_provider
from keeper_manifest.providers._commander_handlers import pam_core as pam_core_handler

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_ROOT = _REPO_ROOT / "src" / "keeper_manifest"
_ALLOWED_DIRFD_FILES = frozenset(
    {
        Path("core") / "path_guard.py",
        Path("core") / "boundaries" / "fs.py",
    }
)
_REPLACE_SINKS = frozenset(
    {
        "write_text_atomic",
        "write_bytes_atomic",
        "replace",
        "unlink_if_exists",
    }
)


def _call_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def test_no_direct_dirfd_writer_outside_boundary_modules() -> None:
    """Production callers must route through cross-platform atomic writers."""
    offenders: list[str] = []
    for py_file in sorted(_SRC_ROOT.rglob("*.py")):
        rel = py_file.relative_to(_SRC_ROOT)
        if rel in _ALLOWED_DIRFD_FILES:
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name in {"write_text_atomic_dirfd", "write_bytes_atomic_dirfd"}:
                        offenders.append(f"{rel}:{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.Call):
                name = _call_name(node.func)
                if name in {"write_text_atomic_dirfd", "write_bytes_atomic_dirfd"}:
                    offenders.append(f"{rel}:{node.lineno}: call {name}()")
    assert offenders == []


def test_no_named_temporary_file_held_open_across_atomic_replace() -> None:
    """Do not hold a NamedTemporaryFile handle open while replacing/unlinking it."""
    offenders: list[str] = []
    for py_file in sorted(_SRC_ROOT.rglob("*.py")):
        rel = py_file.relative_to(_SRC_ROOT)
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if not isinstance(node, ast.With):
                continue
            opens_named_temp = any(
                isinstance(item.context_expr, ast.Call)
                and _call_name(item.context_expr.func) == "NamedTemporaryFile"
                for item in node.items
            )
            if not opens_named_temp:
                continue
            for stmt in node.body:
                for inner in ast.walk(stmt):
                    if isinstance(inner, ast.Call):
                        name = _call_name(inner.func)
                        if name in _REPLACE_SINKS:
                            offenders.append(
                                f"{rel}:{inner.lineno}: {name}() inside NamedTemporaryFile"
                            )
    assert offenders == []


def test_writers_succeed_without_dir_fd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Report, checkpoint, adopt (no anchor), and Terraform writers work via non-dir_fd path."""
    monkeypatch.setattr(path_guard, "_SUPPORTS_DIR_FD", False)

    # 1. cmd_report._write_or_echo (nested output + validation)
    report_out = tmp_path / "reports" / "nested" / "audit.json"
    cmd_report._write_or_echo('{"ok": true}\n', str(report_out))
    assert json.loads(report_out.read_text(encoding="utf-8")) == {"ok": True}

    with pytest.raises(click.ClickException):
        cmd_report._write_or_echo("x", str(tmp_path / "a" / ".." / "escape.json"))
    with pytest.raises(click.ClickException):
        cmd_report._write_or_echo("x", str(tmp_path / "dir") + "/")
    with pytest.raises(click.ClickException):
        cmd_report._write_or_echo("x", "   ")

    # 2. ApplyCheckpoint._save and clear
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("schema: pam-environment.v1\n", encoding="utf-8")
    cp = ApplyCheckpoint.load_or_create(str(manifest), "abc123")
    cp.mark_applied("res.db", "create")
    cp_data = json.loads(cp._path.read_text(encoding="utf-8"))
    assert cp_data["manifest_hash"] == "abc123"
    assert [e["uid_ref"] for e in cp_data["entries"]] == ["res.db"]
    cp.clear()
    assert not cp._path.exists()

    # 3. adoption.engine._write_output_manifest (no-anchor branch)
    adopt_out = tmp_path / "adopt-out" / "manifest.yaml"
    monkeypatch.setattr(adopt_engine, "_find_write_anchor", lambda _p: None)
    assert adopt_engine._write_output_manifest(adopt_out, "version: '1'\n", Console()) is True
    assert adopt_out.read_text(encoding="utf-8") == "version: '1'\n"

    # 4. terraform_provider._write_generated_hcl
    tf_out = tmp_path / "tf-out" / "generated.tf"
    terraform_provider._write_generated_hcl(tf_out, "locals {}\n")
    assert tf_out.read_text(encoding="utf-8") == "locals {}\n"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode assertion")
def test_report_write_preserves_0600_without_dir_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os
    import stat

    monkeypatch.setattr(path_guard, "_SUPPORTS_DIR_FD", False)
    old_umask = os.umask(0o000)
    try:
        out = tmp_path / "priv" / "audit.json"
        cmd_report._write_or_echo('{"ok": true}\n', str(out))
        assert stat.S_IMODE(out.lstat().st_mode) == 0o600
    finally:
        os.umask(old_umask)


def test_pam_payload_staging_writes_and_cleans_up_without_open_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PAM payload staging writes via km_fs.write_text_atomic without holding a handle open."""
    import tempfile

    staging_root = tmp_path / "staging"
    staging_root.mkdir()
    created_dirs: list[Path] = []
    real_mkdtemp = tempfile.mkdtemp

    def fake_mkdtemp(*args: Any, **kwargs: Any) -> str:
        kwargs["dir"] = staging_root
        created = Path(real_mkdtemp(*args, **kwargs))
        created_dirs.append(created)
        return str(created)

    monkeypatch.setattr(pam_core_handler.tempfile, "mkdtemp", fake_mkdtemp)
    monkeypatch.setattr(
        commander_cli_mod,
        "resolve_safe_keeper_executable",
        lambda _bin, **_kw: str(tmp_path / "keeper"),
    )
    monkeypatch.setattr(
        commander_cli_mod, "_ensure_keepercommander_version_for_apply", lambda: None
    )
    monkeypatch.setattr(
        commander_cli_mod,
        "to_pam_import_json",
        lambda _manifest: {"pam_configuration": [{"title": "cfg"}], "resources": []},
    )

    provider = commander_cli_mod.CommanderCliProvider(
        manifest_source={
            "version": "1",
            "name": "win-stage-test",
            "resources": [{"uid_ref": "res.db", "type": "pamDatabase", "title": "db-1"}],
        }
    )
    seen_payloads: list[dict[str, Any]] = []
    seen_files: list[Path] = []

    def fake_run_cmd(cmd: list[str]) -> str:
        if "--file" in cmd:
            payload_path = Path(cmd[cmd.index("--file") + 1])
            seen_files.append(payload_path)
            seen_payloads.append(json.loads(payload_path.read_text(encoding="utf-8")))
        return "ok"

    monkeypatch.setattr(provider, "_run_cmd", fake_run_cmd)
    plan = Plan(
        manifest_name="win-stage-test",
        changes=[
            Change(
                resource_type="pamDatabase",
                uid_ref="res.db",
                title="db-1",
                kind=ChangeKind.CREATE,
            )
        ],
    )
    provider.apply_plan(plan, dry_run=True)

    assert len(created_dirs) == 1
    assert not created_dirs[0].exists()
    assert len(seen_files) == 1
    assert seen_files[0].suffix == ".json"
    assert not seen_files[0].exists()
    assert seen_payloads == [{"pam_configuration": [{"title": "cfg"}], "resources": []}]
