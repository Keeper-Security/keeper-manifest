"""Holdout security tests for bounded reads, deduped git-config overrides, and file modes."""

from __future__ import annotations

import ast
import os
import stat
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import cmd_drift_watch, main
from keeper_manifest.cli._precommit import scan as pc_scan
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.git_config import repo_git_config_overrides
from keeper_manifest.core.resource_limits import ResourceLimitError, read_bytes_limited
from keeper_manifest.migrate.sdk_snippets import inject_sdk
from keeper_manifest_drift_watch import drift_watch

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode/FIFO semantics")

_W1_MIGRATED_FILES = (
    "src/keeper-manifest-drift-watch/keeper_manifest_drift_watch/drift_watch.py",
    "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/mock_provider.py",
    "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/km_describe_family.py",
    "src/keeper_manifest/cli/_plan/build.py",
    "src/keeper_manifest/cli/_precommit/scan.py",
    "src/keeper_manifest/cli/_report/runner.py",
    "src/keeper_manifest/cli/audit_chain.py",
    "src/keeper_manifest/cli/cmd_drift_watch.py",
    "src/keeper_manifest/cli/cmd_plan.py",
    "src/keeper_manifest/migrate/from_env.py",
    "src/keeper_manifest/migrate/from_kubernetes.py",
    "src/keeper_manifest/migrate/plan.py",
    "src/keeper_manifest/migrate/rewriter.py",
    "src/keeper_manifest/migrate/scanner.py",
)

_REPO_ROOT = Path(__file__).resolve().parents[3]


def _load_boundary_guard():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "boundary_guard_holdout", _REPO_ROOT / "scripts" / "security" / "boundary_guard.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_shared_readers_refuse_symlink_and_oversized_targets(tmp_path: Path) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"sensitive-data")
    link = tmp_path / "link.txt"
    link.symlink_to(secret)

    with km_fs.WorkspaceRoot(tmp_path, label="holdout") as ws:
        with pytest.raises(ValueError, match="symlink"):
            km_fs.read_bytes(ws, "link.txt", max_bytes=64, label="holdout")
        with pytest.raises(ValueError, match="symlink"):
            km_fs.read_text(ws, "link.txt", max_bytes=64, label="holdout")
        with pytest.raises(km_fs.ResourceLimitError, match="exceeds"):
            km_fs.read_bytes(ws, "secret.txt", max_bytes=4, label="holdout")

    with pytest.raises(ResourceLimitError, match="symlink"):
        read_bytes_limited(link, max_bytes=64, label="holdout", limit_name="TEST_LIMIT")
    with pytest.raises(ResourceLimitError, match="exceeding"):
        read_bytes_limited(secret, max_bytes=4, label="holdout", limit_name="TEST_LIMIT")


@posix_only
def test_shared_readers_refuse_fifo_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)

    with km_fs.WorkspaceRoot(tmp_path, label="holdout") as ws:
        with pytest.raises(ValueError, match="regular file"):
            km_fs.read_bytes(ws, "pipe", max_bytes=64, label="holdout")

    with pytest.raises(ResourceLimitError, match="non-regular"):
        read_bytes_limited(fifo, max_bytes=64, label="holdout", limit_name="TEST_LIMIT")


def test_deduped_git_config_neutralizes_fsmonitor_and_filters_identically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    git_dir = repo / ".git"
    git_dir.mkdir(parents=True)
    (git_dir / "config").write_text(
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tfsmonitor = /bin/evil-monitor\n"
        '[filter "evil"]\n'
        "\tclean = /bin/evil-clean\n"
        "\tsmudge = /bin/evil-smudge\n"
        "\tprocess = /bin/evil-proc\n"
        "\trequired = true\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("GIT_DIR", raising=False)

    expected = [
        "-c",
        "core.fsmonitor=false",
        "-c",
        "filter.evil.clean=",
        "-c",
        "filter.evil.smudge=",
        "-c",
        "filter.evil.process=",
        "-c",
        "filter.evil.required=false",
    ]
    assert repo_git_config_overrides(str(repo)) == expected
    assert drift_watch._repo_git_config_overrides(str(repo)) == expected
    assert pc_scan._repo_git_config_overrides(str(repo)) == expected
    assert cmd_drift_watch._repo_git_filter_overrides(str(repo)) == expected


def test_deduped_git_config_same_line_core_fsmonitor_neutralized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    git_dir = repo / ".git"
    git_dir.mkdir(parents=True)
    (git_dir / "config").write_text(
        "[core] fsmonitor = /bin/evil-monitor\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("GIT_DIR", raising=False)

    expected = ["-c", "core.fsmonitor=false"]
    assert drift_watch._repo_git_config_overrides(str(repo)) == expected
    assert pc_scan._repo_git_config_overrides(str(repo)) == expected
    assert cmd_drift_watch._repo_git_filter_overrides(str(repo)) == expected


@posix_only
def test_deduped_git_config_refuses_fifo_and_symlink_worktree_cfg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GIT_DIR", raising=False)

    repo_fifo = tmp_path / "repo-fifo"
    (repo_fifo / ".git").mkdir(parents=True)
    os.mkfifo(repo_fifo / ".git" / "config")
    for fn in (
        drift_watch._repo_git_config_overrides,
        pc_scan._repo_git_config_overrides,
        cmd_drift_watch._repo_git_filter_overrides,
    ):
        with pytest.raises(ValueError, match="non-regular"):
            fn(str(repo_fifo))

    repo_wt = tmp_path / "repo-wt"
    (repo_wt / ".git").mkdir(parents=True)
    (repo_wt / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n")
    outside = tmp_path / "outside.cfg"
    outside.write_text('[filter "x"]\n\tclean = cat\n', encoding="utf-8")
    (repo_wt / ".git" / "config.worktree").symlink_to(outside)
    for fn in (
        drift_watch._repo_git_config_overrides,
        pc_scan._repo_git_config_overrides,
        cmd_drift_watch._repo_git_filter_overrides,
    ):
        with pytest.raises(ValueError, match="symlinked"):
            fn(str(repo_wt))


def test_deduped_git_config_refuses_bad_subsection_identically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    git_dir = repo / ".git"
    git_dir.mkdir(parents=True)
    (git_dir / "config").write_text(
        '[filter "bad=name"]\n\tclean = /bin/evil\n',
        encoding="utf-8",
    )
    monkeypatch.delenv("GIT_DIR", raising=False)

    assert drift_watch._repo_git_config_overrides(str(repo)) == []
    assert pc_scan._repo_git_config_overrides(str(repo)) == []
    assert cmd_drift_watch._repo_git_filter_overrides(str(repo)) == []


@posix_only
def test_generated_compose_and_sdk_shell_snippet_have_no_execute_bit(tmp_path: Path) -> None:
    manifest = tmp_path / "vault.yaml"
    manifest.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: db\n"
        "    type: login\n"
        "    title: DB\n"
        "    fields:\n"
        "      - type: password\n"
        "        env_var: DB_PASS\n"
        "        password_ksm_ref: UID_DB:password\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "compose"
    override = out_dir / "docker-compose.override.yml"
    script = out_dir / "inject-secrets.sh"

    old_umask = os.umask(0o000)
    try:
        result = CliRunner().invoke(
            main,
            ["generate-compose", "--manifest", str(manifest), "--output", str(override)],
        )
        sdk_dir = tmp_path / "sdk"
        written = inject_sdk(sdk_dir, "shell", ["DB_PASS"])
    finally:
        os.umask(old_umask)

    assert result.exit_code == 0, result.output
    for artifact in (override, script, *written):
        mode = stat.S_IMODE(artifact.stat().st_mode)
        assert mode == 0o600, f"{artifact.name} expected 0o600, got 0o{mode:o}"
        assert (mode & 0o177) == 0


def test_boundary_guard_keeps_read_and_mode_checks_strict() -> None:
    bg = _load_boundary_guard()

    # Rebinding km_fs invalidates the trusted alias so Path-like read_bytes fires.
    shadowed = (
        "from pathlib import Path\n"
        "from keeper_manifest.core.boundaries import fs as km_fs\n"
        "def load():\n"
        "    km_fs = Path('secret')\n"
        "    return km_fs.read_bytes()\n"
    )
    hits = {(f.rule, f.target) for f in bg.scan_source(shadowed, "src/keeper_manifest/cli/x.py")}
    assert ("unbounded-file-read", "Path.read_bytes") in hits

    # install.py allows write_text_atomic(mode=0o700, allow_executable=True) ONLY.
    ok_hook = (
        "from keeper_manifest.core.boundaries import fs as km_fs\n"
        "def f(root):\n"
        "    km_fs.write_text_atomic(root, 'pre-commit', '#!/bin/sh', mode=0o700, allow_executable=True)\n"
    )
    assert bg.scan_source(ok_hook, "src/keeper_manifest/cli/_precommit/install.py") == []

    missing_flag = (
        "from keeper_manifest.core.boundaries import fs as km_fs\n"
        "def f(root):\n"
        "    km_fs.write_text_atomic(root, 'pre-commit', '#!/bin/sh', mode=0o700)\n"
    )
    assert [
        (f.rule, f.target)
        for f in bg.scan_source(missing_flag, "src/keeper_manifest/cli/_precommit/install.py")
    ] == [
        ("executable-file-mode", "keeper_manifest.core.boundaries.fs.write_text_atomic(mode=0o700)")
    ]

    bad_mode = (
        "from keeper_manifest.core.boundaries import fs as km_fs\n"
        "def f(root):\n"
        "    km_fs.write_text_atomic(root, 'pre-commit', '#!/bin/sh', mode=0o755, allow_executable=True)\n"
    )
    assert [
        (f.rule, f.target)
        for f in bg.scan_source(bad_mode, "src/keeper_manifest/cli/_precommit/install.py")
    ] == [
        ("executable-file-mode", "keeper_manifest.core.boundaries.fs.write_text_atomic(mode=0o755)")
    ]

    # Non-install callers must still be rejected even with allow_executable=True.
    assert [
        (f.rule, f.target) for f in bg.scan_source(ok_hook, "src/keeper_manifest/cli/other.py")
    ] == [
        ("executable-file-mode", "keeper_manifest.core.boundaries.fs.write_text_atomic(mode=0o700)")
    ]


def test_w1_migrated_files_have_zero_unbounded_reads_and_no_git_config_duplication() -> None:
    bg = _load_boundary_guard()
    for rel in _W1_MIGRATED_FILES:
        src = (_REPO_ROOT / rel).read_text(encoding="utf-8")
        read_findings = [f for f in bg.scan_source(src, rel) if f.rule == "unbounded-file-read"]
        assert read_findings == [], f"{rel}: unexpected unbounded reads {read_findings}"

    for rel in (
        "src/keeper-manifest-drift-watch/keeper_manifest_drift_watch/drift_watch.py",
        "src/keeper_manifest/cli/_precommit/scan.py",
        "src/keeper_manifest/cli/cmd_drift_watch.py",
    ):
        src = (_REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "_GIT_SECTION_RE" not in src, f"{rel} still duplicates git config parser"
        tree = ast.parse(src, filename=rel)
        imports_shared = any(
            isinstance(node, ast.ImportFrom) and node.module == "keeper_manifest.core.git_config"
            for node in ast.walk(tree)
        )
        assert imports_shared, f"{rel} must delegate to keeper_manifest.core.git_config"
