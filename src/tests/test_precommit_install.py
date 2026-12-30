"""Tests for ``keeper-manifest pre-commit install`` - idempotent install, refusal on non-Keeper Manifest hook."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli._precommit.group import precommit_group
from keeper_manifest.cli._precommit.install import (
    _KEEPER_MANIFEST_MARKER,
    EXIT_GENERIC,
    EXIT_OK,
    _is_keeper_manifest_hook,
)

# ---------------------------------------------------------------------------
# Unit tests: _is_keeper_manifest_hook
# ---------------------------------------------------------------------------


def test_is_keeper_manifest_hook_recognises_marker(tmp_path: Path) -> None:
    hook = tmp_path / "pre-commit"
    hook.write_text(f"#!/bin/sh\n{_KEEPER_MANIFEST_MARKER}\nkeeper-manifest pre-commit scan\n")
    assert _is_keeper_manifest_hook(hook) is True


def test_is_keeper_manifest_hook_rejects_foreign_hook(tmp_path: Path) -> None:
    hook = tmp_path / "pre-commit"
    hook.write_text("#!/bin/sh\necho 'custom hook'\n")
    assert _is_keeper_manifest_hook(hook) is False


def test_is_keeper_manifest_hook_missing_file_returns_false(tmp_path: Path) -> None:
    assert _is_keeper_manifest_hook(tmp_path / "pre-commit") is False


# ---------------------------------------------------------------------------
# CLI integration tests
# ---------------------------------------------------------------------------


def _run_install(hooks_dir: str, extra_args: list[str] | None = None) -> tuple[int, str]:
    runner = CliRunner()
    result = runner.invoke(
        precommit_group, ["install", "--hooks-dir", hooks_dir] + (extra_args or [])
    )
    return result.exit_code, result.output


def test_install_creates_hook_file(tmp_path: Path) -> None:
    code, output = _run_install(str(tmp_path))
    assert code == EXIT_OK
    hook = tmp_path / "pre-commit"
    assert hook.exists()
    text = hook.read_text()
    assert _KEEPER_MANIFEST_MARKER in text
    assert "keeper-manifest pre-commit scan" in text


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: Windows st_mode lacks S_IXUSR on extensionless scripts",
)
def test_install_hook_is_executable(tmp_path: Path) -> None:
    _run_install(str(tmp_path))
    hook = tmp_path / "pre-commit"
    mode = hook.stat().st_mode
    assert mode & stat.S_IXUSR, "Hook file is not executable"


def test_install_idempotent(tmp_path: Path) -> None:
    code1, _ = _run_install(str(tmp_path))
    code2, output2 = _run_install(str(tmp_path))
    assert code1 == EXIT_OK
    assert code2 == EXIT_OK
    assert "already installed" in output2.lower()


def test_install_refuses_non_keeper_manifest_hook(tmp_path: Path) -> None:
    hook = tmp_path / "pre-commit"
    hook.write_text("#!/bin/sh\necho 'existing custom hook'\n")
    code, output = _run_install(str(tmp_path))
    assert code == EXIT_GENERIC
    existing_text = hook.read_text()
    assert "existing custom hook" in existing_text  # untouched


def test_install_refuses_non_keeper_manifest_hook_shows_instructions(tmp_path: Path) -> None:
    hook = tmp_path / "pre-commit"
    hook.write_text("#!/bin/sh\necho 'foreign'\n")
    _code, output = _run_install(str(tmp_path))
    # Instructions should mention manual merge or backup
    assert any(kw in output.lower() for kw in ("merge", "back up", "mv", "inspect"))


def test_remove_keeper_manifest_hook(tmp_path: Path) -> None:
    _run_install(str(tmp_path))
    code, output = _run_install(str(tmp_path), ["--remove"])
    assert code == EXIT_OK
    assert not (tmp_path / "pre-commit").exists()


def test_remove_no_hook_is_noop(tmp_path: Path) -> None:
    code, output = _run_install(str(tmp_path), ["--remove"])
    assert code == EXIT_OK
    assert "nothing to remove" in output.lower()


def test_remove_refuses_non_keeper_manifest_hook(tmp_path: Path) -> None:
    hook = tmp_path / "pre-commit"
    hook.write_text("#!/bin/sh\necho 'foreign'\n")
    code, _output = _run_install(str(tmp_path), ["--remove"])
    assert code == EXIT_GENERIC
    assert hook.exists()  # must not have been deleted
