"""Unit tests for hardened helpers in ``keeper_manifest.core.path_guard``."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from keeper_manifest.core.path_guard import (
    atomic_write_text,
    confined_path,
    ensure_private_dir,
    reject_symlink_ancestors,
    reject_virtualenv_ancestors,
    validate_repo_write_target,
)


def test_reject_symlink_ancestors_blocks_intermediate_and_leaf(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    real_dir = root / "real"
    real_dir.mkdir()
    target_file = real_dir / "ok.txt"
    target_file.write_text("ok", encoding="utf-8")

    (root / "mid_link").symlink_to(real_dir, target_is_directory=True)
    (root / "leaf_link").symlink_to(target_file)

    reject_symlink_ancestors(target_file, root, label="t")
    with pytest.raises(ValueError, match="symlink"):
        reject_symlink_ancestors(root / "mid_link" / "ok.txt", root, label="t")
    with pytest.raises(ValueError, match="symlink"):
        reject_symlink_ancestors(root / "leaf_link", root, label="t")


def test_confined_path_rejects_windows_unsafe_intermediate_components(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    for bad in ("CON/file.txt", "a/NUL.txt", "a/file:stream/b", "sub\\AUX\\x"):
        with pytest.raises(ValueError):
            confined_path(bad, root, label="p")


def test_atomic_write_text_refuses_symlink_fifo_dir_and_windows_names(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    real = root / "real.txt"
    real.write_text("keep", encoding="utf-8")
    link = root / "link.txt"
    link.symlink_to(real)

    with pytest.raises(ValueError, match="symlink"):
        atomic_write_text(link, "pwn", root=root)
    assert real.read_text(encoding="utf-8") == "keep"

    subdir = root / "subdir"
    subdir.mkdir()
    with pytest.raises(IsADirectoryError):
        atomic_write_text(subdir, "pwn", root=root)

    if hasattr(os, "mkfifo"):
        fifo = root / "pipe"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="non-regular"):
            atomic_write_text(fifo, "pwn", root=root)

    with pytest.raises(ValueError):
        atomic_write_text(root / "CON" / "x.txt", "pwn", root=root)

    ok = root / "sub" / "ok.txt"
    atomic_write_text(ok, "hello", mode=0o600, root=root)
    assert ok.read_text(encoding="utf-8") == "hello"
    if os.name != "nt":
        assert stat.S_IMODE(ok.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    "bad",
    [
        "/etc/passwd",
        "../outside",
        "a/../b",
        ".git/hooks/pre-commit",
        ".GIT/config",
        "nested/.git./hooks/x",
        "node_modules/pkg/index.js",
        "NODE_MODULES /pkg/x",
        ".vscode/settings.json",
        ".husky/pre-commit",
        "sitecustomize.py",
        "conftest.py",
        "package.json",
        "pyproject.toml",
        "Makefile",
        ".bashrc",
        ".envrc",
        ".ssh/authorized_keys",
        "CON",
        "foo:ads",
        "a\x00b",
        "a\nb",
        ".github/workflows/ci.sh",
    ],
)
def test_validate_repo_write_target_blocks_hostile_paths(bad: str) -> None:
    with pytest.raises(ValueError):
        validate_repo_write_target(bad, label="target", allow_github_workflows=True)


def test_validate_repo_write_target_allows_safe_paths() -> None:
    assert validate_repo_write_target("src/app.py", label="t").as_posix() == "src/app.py"
    assert (
        validate_repo_write_target(
            ".github/workflows/ci.yml", label="t", allow_github_workflows=True
        ).as_posix()
        == ".github/workflows/ci.yml"
    )
    assert (
        validate_repo_write_target(
            ".env", label="t", allow_dot_filenames=frozenset({".env"})
        ).as_posix()
        == ".env"
    )


def test_ensure_private_dir_creates_0700_and_rejects_symlink_and_file(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    real_dir = ensure_private_dir(root / "priv" / "nested", root=root)
    assert real_dir.is_dir()
    if os.name != "nt":
        assert stat.S_IMODE(real_dir.stat().st_mode) == 0o700

    (root / "dir_link").symlink_to(real_dir, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        ensure_private_dir(root / "dir_link", root=root)
    with pytest.raises(ValueError, match="symlink"):
        ensure_private_dir(root / "dir_link" / "sub", root=root)

    reg = root / "regular.txt"
    reg.write_text("hi", encoding="utf-8")
    with pytest.raises(ValueError, match="not a directory"):
        ensure_private_dir(reg, root=root)


def test_reject_virtualenv_ancestors_blocks_pyvenv_and_conda(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    myenv = root / "myenv" / "bin"
    myenv.mkdir(parents=True)
    (root / "myenv" / "pyvenv.cfg").write_text("home=/usr/bin\n", encoding="utf-8")
    with pytest.raises(ValueError, match="virtualenv"):
        reject_virtualenv_ancestors(myenv / "activate", root, label="t")

    myconda = root / "myconda" / "bin"
    (root / "myconda" / "conda-meta").mkdir(parents=True)
    myconda.mkdir(parents=True)
    with pytest.raises(ValueError, match="conda"):
        reject_virtualenv_ancestors(myconda / "activate", root, label="t")

    normal = root / "src" / "app.py"
    normal.parent.mkdir(parents=True)
    reject_virtualenv_ancestors(normal, root, label="t")


def test_validate_repo_write_target_terraform_and_project_config_mode() -> None:
    for blocked in (".terraform/modules/x.tf", ".terragrunt-cache/x.tf"):
        with pytest.raises(ValueError):
            validate_repo_write_target(blocked, label="t", allow_project_config_files=True)
    for allowed in (
        "tests/conftest.py",
        "package.json",
        "pyproject.toml",
        "setup.cfg",
        "Makefile",
        ".circleci/config.yml",
        ".streamlit/secrets.toml",
    ):
        assert validate_repo_write_target(allowed, label="t", allow_project_config_files=True)
        if allowed not in {".circleci/config.yml", ".streamlit/secrets.toml", "tests/conftest.py"}:
            with pytest.raises(ValueError):
                validate_repo_write_target(allowed, label="t", allow_project_config_files=False)
    for still_blocked in (
        ".bashrc",
        ".gitmodules",
        ".pre-commit-config.yaml",
        "sitecustomize.py",
        ".vscode/tasks.json",
        ".VSCODE/TASKS.JSON",
    ):
        with pytest.raises(ValueError):
            validate_repo_write_target(still_blocked, label="t", allow_project_config_files=True)
    assert (
        validate_repo_write_target(
            ".vscode/settings.json", label="t", allow_project_config_files=True
        ).as_posix()
        == ".vscode/settings.json"
    )
