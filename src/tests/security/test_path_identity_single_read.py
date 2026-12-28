"""Regression tests for family-level path identity and single-read manifest loading."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import click
import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli import family_import, plan_context
from keeper_manifest.cli.main import cli
from keeper_manifest.core import ManifestError
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.manifest import (
    load_declarative_manifest,
    read_manifest_document,
    read_manifest_document_with_locks,
)
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    read_bytes_limited,
    read_yaml_file_limited,
)

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink semantics")

_VAULT_YAML_LOCKED = """\
schema: keeper-vault.v1
name: inside-vault
lock:
  mode: enforce
records:
  - uid_ref: rec.inside
    type: login
    title: Inside Record
"""

_VAULT_YAML_UNLOCKED = """\
schema: keeper-vault.v1
name: swapped-vault
records:
  - uid_ref: rec.swapped
    type: login
    title: Swapped Record
"""

_OUTSIDE_KSM_YAML = """\
schema: keeper-ksm.v1
apps:
  - uid_ref: app.outside
    name: Outside App
"""


def _make_swapped_bundle(tmp_path: Path, *, with_index: bool = True) -> tuple[Path, Path, Path]:
    bundle = tmp_path / "bundle"
    sub = bundle / "sub"
    sub.mkdir(parents=True)
    target = sub / "one.yaml"
    target.write_text(_VAULT_YAML_LOCKED, encoding="utf-8")
    if with_index:
        (bundle / family_import.INDEX_NAME).write_text(
            yaml.safe_dump({"manifests": [{"file": "sub/one.yaml"}]}),
            encoding="utf-8",
        )
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "one.yaml").write_text(_OUTSIDE_KSM_YAML, encoding="utf-8")
    return bundle, sub, outside


def _swap_dir_with_symlink(subdir: Path, outside: Path) -> Path:
    backup = subdir.parent / f"{subdir.name}_orig"
    subdir.rename(backup)
    subdir.symlink_to(outside)
    return backup


def _minimal_plan_ctx(provider: str = "mock") -> click.Context:
    renderer = SimpleNamespace(
        render_plan=lambda _plan: "plan",
        render_outcomes=lambda _outcomes: "outcomes",
    )
    return click.Context(
        click.Command("plan"),
        obj={"provider": provider, "folder_uid": None, "renderer": renderer},
    )


def test_folder_entries_parent_swap_fails_closed_on_raw_reopen(tmp_path: Path) -> None:
    """Swapping a subdirectory for a symlink after enumeration must fail closed."""
    bundle, sub, outside = _make_swapped_bundle(tmp_path, with_index=True)
    entries = list(family_import._folder_entries(bundle))
    assert len(entries) == 1
    entry_path, rel_name, _folder_uid = entries[0]
    assert rel_name == "sub/one.yaml"

    _swap_dir_with_symlink(sub, outside)

    with pytest.raises(ManifestError, match="symlink"):
        read_manifest_document_with_locks(entry_path)


def test_import_folder_uses_pinned_in_memory_snapshot_after_parent_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """import_folder holds WorkspaceRoot and passes the single-read snapshot without reopening."""
    bundle, sub, outside = _make_swapped_bundle(tmp_path, with_index=True)
    seen_families: list[str] = []
    seen_titles: list[str] = []
    seen_locks: list[Any] = []
    disk_reopens: list[Path] = []
    orig_read_with_locks = plan_context._read_plan_lock_intents

    def _spy_read_locks(ctx: click.Context, manifest_path: Path, *, use_merged_document: bool):
        if not use_merged_document:
            disk_reopens.append(manifest_path)
        return orig_read_with_locks(ctx, manifest_path, use_merged_document=use_merged_document)

    orig_read_pinned = family_import._read_folder_entries_pinned

    def _read_then_swap(root: km_fs.WorkspaceRoot):
        entries = orig_read_pinned(root)
        # Attacker swaps bundle/sub right after enumeration finishes.
        _swap_dir_with_symlink(sub, outside)
        return entries

    def _capture_load(ctx: click.Context, manifest_path: Path):
        loaded = plan_context._load_plan_context(ctx, manifest_path)
        if loaded.vault is not None:
            seen_families.append("keeper-vault.v1")
            seen_titles.extend(rec.title for rec in loaded.vault.records)
        elif loaded.ksm is not None:
            seen_families.append("keeper-ksm.v1")
        seen_locks.append(ctx.obj.get("_lock_intents"))
        return loaded

    monkeypatch.setattr(family_import, "_read_folder_entries_pinned", _read_then_swap)
    monkeypatch.setattr(plan_context, "_read_plan_lock_intents", _spy_read_locks)

    ctx = _minimal_plan_ctx()
    code = family_import.import_folder(
        ctx,
        bundle,
        auto_approve=True,
        dry_run=True,
        load_plan_context=_capture_load,
    )
    assert code == family_import.EXIT_OK
    assert seen_families == ["keeper-vault.v1"]
    assert seen_titles == ["Inside Record"]
    assert len(seen_locks) == 1
    assert None in seen_locks[0] and seen_locks[0][None].mode == "enforce"
    assert disk_reopens == []


def test_import_folder_walk_refuses_parent_symlink_and_symlink_manifest(tmp_path: Path) -> None:
    """Walk discovery without export-index.yaml never escapes via symlink subdirs or files."""
    bundle = tmp_path / "bundle"
    real_sub = bundle / "real"
    real_sub.mkdir(parents=True)
    (real_sub / "ok.yaml").write_text(_VAULT_YAML_LOCKED, encoding="utf-8")

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "escape.yaml").write_text(_OUTSIDE_KSM_YAML, encoding="utf-8")
    (bundle / "sym_dir").symlink_to(outside)

    entries = list(family_import._folder_entries(bundle))
    assert [rel for _path, rel, _uid in entries] == ["real/ok.yaml"]

    (bundle / "sym_leaf.yaml").symlink_to(outside / "escape.yaml")
    with pytest.raises(click.ClickException, match="symlink"):
        list(family_import._folder_entries(bundle))


def test_load_plan_context_single_read_consistency_for_locks_and_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lock intents and typed manifest must come from one read, never two separate opens."""
    manifest_path = tmp_path / "vault.yaml"
    manifest_path.write_text(_VAULT_YAML_LOCKED, encoding="utf-8")

    import keeper_manifest.core.resource_limits as rl_mod

    real_read_bytes = rl_mod.read_bytes_limited
    read_count = 0

    def _mutating_read_bytes(path: Path, *, max_bytes: int, label: str, limit_name: str) -> bytes:
        nonlocal read_count
        if path == manifest_path:
            read_count += 1
            data = real_read_bytes(path, max_bytes=max_bytes, label=label, limit_name=limit_name)
            # Mutate the file after the first open to catch any second read.
            if read_count == 1:
                manifest_path.write_text(_VAULT_YAML_UNLOCKED, encoding="utf-8")
            return data
        return real_read_bytes(path, max_bytes=max_bytes, label=label, limit_name=limit_name)

    monkeypatch.setattr(rl_mod, "read_bytes_limited", _mutating_read_bytes)

    ctx = _minimal_plan_ctx()
    bundle = plan_context._load_plan_context(ctx, manifest_path)
    assert read_count == 1
    assert bundle.vault is not None
    assert bundle.vault.name == "inside-vault"
    assert bundle.vault.records[0].title == "Inside Record"
    locks = ctx.obj.get("_lock_intents") or {}
    assert None in locks and locks[None].mode == "enforce"


@pytest.mark.parametrize(
    "loader_name",
    ["read_manifest_document", "read_manifest_document_with_locks", "load_declarative_manifest"],
)
def test_sibling_manifest_loaders_reject_parent_symlink_swap(
    tmp_path: Path, loader_name: str
) -> None:
    """All sibling manifest loaders reject parent-directory symlinks."""
    bundle, sub, outside = _make_swapped_bundle(tmp_path, with_index=False)
    target = bundle / "sub" / "one.yaml"
    _swap_dir_with_symlink(sub, outside)

    loader = {
        "read_manifest_document": read_manifest_document,
        "read_manifest_document_with_locks": read_manifest_document_with_locks,
        "load_declarative_manifest": load_declarative_manifest,
    }[loader_name]
    with pytest.raises(ManifestError, match="symlink"):
        loader(target)


def test_read_yaml_file_limited_and_fallback_reject_parent_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both dirfd and non-dirfd fallback paths reject symlink parents."""
    bundle, sub, outside = _make_swapped_bundle(tmp_path, with_index=False)
    target = bundle / "sub" / "one.yaml"
    _swap_dir_with_symlink(sub, outside)

    with pytest.raises(ResourceLimitError, match="symlink"):
        read_yaml_file_limited(
            target,
            max_bytes=4096,
            max_depth=32,
            label="manifest",
            byte_limit_name="LIMIT_BYTES",
            depth_limit_name="LIMIT_DEPTH",
        )

    monkeypatch.setattr(os, "supports_dir_fd", set())
    with pytest.raises(ResourceLimitError, match="symlink"):
        read_bytes_limited(target, max_bytes=4096, label="manifest", limit_name="LIMIT_BYTES")


@pytest.mark.parametrize("command", [["validate"], ["plan"]])
def test_cli_validate_and_plan_reject_parent_symlink_swap(
    tmp_path: Path, command: list[str]
) -> None:
    """CLI validate and plan fail closed on parent-directory symlinks."""
    bundle, sub, outside = _make_swapped_bundle(tmp_path, with_index=False)
    target = bundle / "sub" / "one.yaml"
    _swap_dir_with_symlink(sub, outside)

    result = CliRunner().invoke(cli, [*command, str(target)])
    assert result.exit_code != 0
    assert "keeper-ksm.v1" not in result.output
    assert "Outside App" not in result.output
    assert "symlink" in result.output.lower()


def test_read_bytes_limited_and_iter_regular_files_do_not_leak_fds(tmp_path: Path) -> None:
    """Ensure descriptor-based read and enumeration close every opened descriptor."""
    fd_dir = Path("/dev/fd")
    if not fd_dir.is_dir():
        pytest.skip("/dev/fd unavailable")
    bundle = tmp_path / "bundle"
    (bundle / "a" / "b").mkdir(parents=True)
    target = bundle / "a" / "b" / "one.yaml"
    target.write_text(_VAULT_YAML_LOCKED, encoding="utf-8")

    before = len(list(fd_dir.iterdir()))
    for _ in range(5):
        data = read_bytes_limited(target, max_bytes=4096, label="manifest", limit_name="LIMIT")
        assert b"inside-vault" in data
        with km_fs.WorkspaceRoot(bundle, label="bundle") as root:
            found = km_fs.iter_regular_files_no_follow(root, suffixes=(".yaml", ".yml"))
            assert found == [Path("a/b/one.yaml")]
    assert len(list(fd_dir.iterdir())) == before
