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


def test_dirfd_enotdir_on_symlink_treated_as_eloop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Linux 4.18 may return ENOTDIR instead of ELOOP for O_DIRECTORY | O_NOFOLLOW on a symlink."""
    import errno

    if not (os.open in os.supports_dir_fd and getattr(os, "O_DIRECTORY", 0)):
        pytest.skip("dir_fd + O_DIRECTORY unavailable")

    root_dir = tmp_path / "root"
    root_dir.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    link = root_dir / "link"
    link.symlink_to(outside)
    regular_file = root_dir / "notadir"
    regular_file.write_text("x", encoding="utf-8")

    orig_open = os.open

    def _open_enotdir_for_link(path, flags, mode=0o777, *, dir_fd=None):
        if path == "link" and (flags & os.O_DIRECTORY) and dir_fd is not None:
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory", path)
        return orig_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", _open_enotdir_for_link)
    monkeypatch.setattr(os, "supports_dir_fd", {*os.supports_dir_fd, _open_enotdir_for_link})

    with km_fs.WorkspaceRoot(root_dir, label="test-root") as root:
        with pytest.raises(ValueError, match="refused symlink segment"):
            km_fs._walk_dirfd(root, ("link",), create=False, label="test-root")
        with pytest.raises(NotADirectoryError):
            km_fs._walk_dirfd(root, ("notadir",), create=False, label="test-root")

        with pytest.raises(ValueError, match="refusing symlink inside"):
            km_fs._open_sub_dirfd(root._pinned_fd(), ("link",), label="test-root")
        with pytest.raises(NotADirectoryError):
            km_fs._open_sub_dirfd(root._pinned_fd(), ("notadir",), label="test-root")

    with pytest.raises(ValueError, match="refusing symlink inside"):
        km_fs._open_or_mkdir_dirfd(link, label="test-root")

    # iter_regular_files_no_follow skips symlink entries even when a directory races to a symlink
    # and open raises ENOTDIR.
    real_sub = root_dir / "sub"
    real_sub.mkdir()
    orig_lstat = os.lstat

    def _lstat_as_dir(path, *, dir_fd=None):
        if path == "link" and dir_fd is not None:
            return orig_lstat(real_sub)
        return orig_lstat(path, dir_fd=dir_fd) if dir_fd is not None else orig_lstat(path)

    monkeypatch.setattr(os, "lstat", _lstat_as_dir)
    monkeypatch.setattr(os, "supports_dir_fd", {*os.supports_dir_fd, _lstat_as_dir})
    with km_fs.WorkspaceRoot(root_dir, label="test-root") as root:
        assert km_fs.iter_regular_files_no_follow(root, suffixes=(".yaml",)) == []


def test_ensure_private_dir_enotdir_on_symlink_rejected_as_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno

    from keeper_manifest.core import path_guard
    from keeper_manifest.core.path_guard import ensure_private_dir

    if not (os.open in os.supports_dir_fd and getattr(os, "O_DIRECTORY", 0)):
        pytest.skip("dir_fd + O_DIRECTORY unavailable")

    root_dir = tmp_path / "root"
    root_dir.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    target = root_dir / "link"
    target.mkdir()
    regular_file = root_dir / "notadir"
    regular_file.write_text("x", encoding="utf-8")

    # Simulate a TOCTOU swap right before the dir_fd walk so execution hits
    # os.open -> ENOTDIR (as on Linux 4.18).
    orig_confined = path_guard.confined_path

    def _swap_after_confined(rel: Path, root: Path, *, label: str = "") -> Path:
        out = orig_confined(rel, root, label=label)
        if rel == Path("link") and target.exists() and not target.is_symlink():
            target.rmdir()
            target.symlink_to(outside)
        return out

    monkeypatch.setattr(path_guard, "confined_path", _swap_after_confined)
    orig_open = os.open

    def _open_enotdir_for_link(path, flags, mode=0o777, *, dir_fd=None):
        if path == "link" and (flags & os.O_DIRECTORY) and dir_fd is not None:
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory", path)
        return orig_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", _open_enotdir_for_link)
    monkeypatch.setattr(os, "supports_dir_fd", {*os.supports_dir_fd, _open_enotdir_for_link})

    with pytest.raises(ValueError, match="refusing symlink or junction directory"):
        ensure_private_dir(target, root=root_dir)
    with pytest.raises(ValueError, match="private directory path is not a directory"):
        ensure_private_dir(regular_file, root=root_dir)


def test_linux_supports_dir_fd_without_lstat_enotdir_on_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On Linux Python 3.11, os.lstat is NOT in os.supports_dir_fd (os.stat is).

    ENOTDIR on symlinks must still be classified as symlink refusal in
    open_dir_fd_no_follow, ensure_private_dir, and open_confined_regular_fd,
    while genuine regular-file ENOTDIR must still fail as non-directory.
    """
    import errno

    from keeper_manifest.core import path_guard
    from keeper_manifest.core.path_guard import ensure_private_dir, open_dir_fd_no_follow
    from keeper_manifest.core.resource_limits import open_confined_regular_fd

    if not (
        os.open in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and getattr(os, "O_DIRECTORY", 0)
    ):
        pytest.skip("dir_fd os.open/os.stat + O_DIRECTORY unavailable")

    root_dir = tmp_path / "root"
    root_dir.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "m.yaml").write_text("schema: keeper-vault.v1\n", encoding="utf-8")
    link_dir = root_dir / "link_dir"
    link_dir.symlink_to(outside)
    link_file = root_dir / "link_file.yaml"
    link_file.symlink_to(outside / "m.yaml")
    regular_file = root_dir / "notadir"
    regular_file.write_text("x", encoding="utf-8")

    # Simulate Linux Python 3.11 where os.lstat is absent from os.supports_dir_fd.
    base_supports = set(os.supports_dir_fd) - {os.lstat}
    orig_open = os.open

    def _open_enotdir_for_links(path, flags, mode=0o777, *, dir_fd=None):
        if dir_fd is not None and path in {"link_dir", "priv_link"} and (flags & os.O_DIRECTORY):
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory", path)
        if dir_fd is not None and path == "link_file.yaml":
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory", path)
        return orig_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", _open_enotdir_for_links)
    monkeypatch.setattr(os, "supports_dir_fd", base_supports | {_open_enotdir_for_links})

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)

    # 1. open_dir_fd_no_follow: symlink -> symlink refusal; regular file -> NotADirectoryError.
    with pytest.raises(ValueError, match="symlink or junction refused"):
        open_dir_fd_no_follow(link_dir, dir_flags=dir_flags, o_nofollow=o_nofollow, label="ws")
    with pytest.raises(ValueError, match="NotADirectoryError"):
        open_dir_fd_no_follow(regular_file, dir_flags=dir_flags, o_nofollow=o_nofollow, label="ws")

    # 2. ensure_private_dir: TOCTOU swap to symlink -> symlink refusal; regular file -> not a dir.
    priv_target = root_dir / "priv_link"
    priv_target.mkdir()
    orig_confined = path_guard.confined_path

    def _swap_after_confined(rel: Path, root: Path, *, label: str = "") -> Path:
        out = orig_confined(rel, root, label=label)
        if rel == Path("priv_link") and priv_target.exists() and not priv_target.is_symlink():
            priv_target.rmdir()
            priv_target.symlink_to(outside)
        return out

    monkeypatch.setattr(path_guard, "confined_path", _swap_after_confined)
    with pytest.raises(ValueError, match="refusing symlink or junction directory"):
        ensure_private_dir(priv_target, root=root_dir)
    with pytest.raises(ValueError, match="private directory path is not a directory"):
        ensure_private_dir(regular_file, root=root_dir)

    # 3. open_confined_regular_fd: symlink dir/file -> symlink refusal; regular file as dir -> ENOTDIR.
    with pytest.raises(ResourceLimitError, match="symlink or junction refused"):
        open_confined_regular_fd(root_dir, link_dir / "m.yaml", label="manifest")
    with pytest.raises(ResourceLimitError, match="symlink or junction refused"):
        open_confined_regular_fd(root_dir, link_file, label="manifest")
    with pytest.raises(ResourceLimitError, match="NotADirectoryError"):
        open_confined_regular_fd(root_dir, regular_file / "m.yaml", label="manifest")


def test_packaged_schema_loads_through_symlink_ancestor_but_rejects_symlink_leaf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RHEL/Rocky/Fedora venv/lib64 -> lib symlink ancestors must work; symlink leaves must fail."""
    from contextlib import contextmanager
    from importlib import resources as importlib_resources

    from keeper_manifest.core import locks as locks_mod
    from keeper_manifest.core import schema as schema_mod

    lib_dir = tmp_path / "lib" / "schemas"
    lib_dir.mkdir(parents=True)
    lib64 = tmp_path / "lib64"
    lib64.symlink_to(tmp_path / "lib")

    # Copy real packaged vault schema and lock.v1.schema.json into lib/schemas.
    real_vault_schema = (
        importlib_resources.files("keeper_manifest.core.schemas")
        .joinpath(schema_mod.SCHEMA_RESOURCE_BY_FAMILY["keeper-vault.v1"])
        .read_text(encoding="utf-8")
    )
    real_lock_schema = (
        importlib_resources.files("keeper_manifest.core.schemas._common")
        .joinpath("lock.v1.schema.json")
        .read_text(encoding="utf-8")
    )
    vault_file = lib_dir / "keeper-vault.v1.schema.json"
    vault_file.write_text(real_vault_schema, encoding="utf-8")
    lock_file = lib_dir / "lock.v1.schema.json"
    lock_file.write_text(real_lock_schema, encoding="utf-8")

    # Build symlink leaves inside a real directory.
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_vault = outside / "keeper-vault.v1.schema.json"
    outside_vault.write_text(real_vault_schema, encoding="utf-8")
    outside_lock = outside / "lock.v1.schema.json"
    outside_lock.write_text(real_lock_schema, encoding="utf-8")
    leaf_dir = tmp_path / "real_leaf_dir"
    leaf_dir.mkdir()
    sym_vault = leaf_dir / "keeper-vault.v1.schema.json"
    sym_vault.symlink_to(outside_vault)
    sym_lock = leaf_dir / "lock.v1.schema.json"
    sym_lock.symlink_to(outside_lock)

    def _yield_path(target: Path):
        @contextmanager
        def _as_file(_node):
            yield target

        return _as_file

    locks_mod._lock_fragment_schema.cache_clear()
    try:
        # 1. Symlink ancestor (lib64 -> lib) succeeds for both loaders.
        monkeypatch.setattr(
            schema_mod.resources, "as_file", _yield_path(lib64 / "schemas" / vault_file.name)
        )
        assert "keeper-vault.v1" in schema_mod._read_packaged_schema_bytes("keeper-vault.v1")

        monkeypatch.setattr(
            locks_mod.resources, "as_file", _yield_path(lib64 / "schemas" / lock_file.name)
        )
        loaded_lock = locks_mod._lock_fragment_schema()
        assert isinstance(loaded_lock, dict) and loaded_lock.get("$schema") or loaded_lock

        # 2. Symlink leaf inside a real dir is still refused for both loaders.
        monkeypatch.setattr(schema_mod.resources, "as_file", _yield_path(sym_vault))
        with pytest.raises((ValueError, OSError), match="symlink"):
            schema_mod._read_packaged_schema_bytes("keeper-vault.v1")

        locks_mod._lock_fragment_schema.cache_clear()
        monkeypatch.setattr(locks_mod.resources, "as_file", _yield_path(sym_lock))
        with pytest.raises((ValueError, OSError), match="symlink"):
            locks_mod._lock_fragment_schema()
    finally:
        locks_mod._lock_fragment_schema.cache_clear()
