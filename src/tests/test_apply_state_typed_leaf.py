"""Tests ensuring apply_state treats only typed missing-leaf errors as empty state."""

from __future__ import annotations

import errno
import os
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core import apply_state
from keeper_manifest.core.apply_state import ApplyStateRegistry, DurableContextIdentity
from keeper_manifest.core.boundaries import fs as km_fs


def _make_populated_registry(path: Path) -> DurableContextIdentity:
    ctx = DurableContextIdentity(
        provider="keeper",
        principal="operator@example.com",
        tenant_id="tenant-1",
        target_mc="",
        folder_uid="",
        provider_scope="default",
        account_binding_verified=True,
    )
    reg = ApplyStateRegistry()
    scoped = reg.for_scope(ctx, "keeper-vault:records")
    scoped._entries[(ctx.key(), "keeper-vault:records", "rec.1")] = "UID-EXISTING-1"
    reg.save(path)
    return ctx


def test_absent_leaf_under_existing_root_returns_empty_state(tmp_path: Path) -> None:
    missing_leaf = tmp_path / "state.json"
    assert tmp_path.is_dir()
    assert not missing_leaf.exists()

    assert apply_state._read_state_snapshot(missing_leaf, "KEEPER_TEST_STATE") is None
    loaded = ApplyStateRegistry.load(missing_leaf)
    assert loaded.mappings == {}

    with km_fs.WorkspaceRoot(tmp_path, label="persistent state") as root:
        loaded_in_root = ApplyStateRegistry.load_in_root(root, "state.json")
        assert loaded_in_root.mappings == {}


def test_missing_root_ancestor_fails_closed(tmp_path: Path) -> None:
    missing_parent = tmp_path / "nonexistent-parent"
    state_path = missing_parent / "state.json"
    assert not os.path.lexists(missing_parent)

    with pytest.raises((ValueError, OSError)):
        apply_state._read_state_snapshot(state_path, "KEEPER_TEST_STATE")

    with pytest.raises((ValueError, OSError)):
        ApplyStateRegistry.load(state_path)


def test_fault_injected_root_open_unreadable_fnf_raises_with_existing_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "state.json"
    _make_populated_registry(state_path)
    assert state_path.exists()

    def fail_root_open(*args: Any, **kwargs: Any) -> Any:
        raise ValueError("persistent state unreadable: FileNotFoundError")

    monkeypatch.setattr(km_fs, "open_dir_fd_no_follow", fail_root_open)
    monkeypatch.setattr(km_fs, "open_dir_path_no_follow", fail_root_open)
    monkeypatch.setattr(km_fs._win_ntfs, "open_dir_handle_no_follow", fail_root_open)

    with pytest.raises(ValueError, match="unreadable: FileNotFoundError"):
        apply_state._read_state_snapshot(state_path, "KEEPER_TEST_STATE")

    with pytest.raises(ValueError, match="unreadable: FileNotFoundError"):
        ApplyStateRegistry.load(state_path)


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: ValueError("persistent state unreadable: FileNotFoundError"),
        lambda: FileNotFoundError(errno.ENOENT, "missing root ancestor"),
        lambda: PermissionError(errno.EACCES, "root directory access denied"),
        lambda: OSError(errno.EIO, "root directory I/O error"),
    ],
    ids=["value-error-fnf-msg", "root-file-not-found", "root-permission-error", "root-os-error"],
)
def test_root_open_errors_never_return_empty_state_even_when_parent_absent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc_factory: Any,
) -> None:
    state_path = tmp_path / "absent-parent" / "state.json"
    assert not os.path.lexists(state_path.parent)
    expected_exc = exc_factory()

    def fail_workspace_root(*args: Any, **kwargs: Any) -> Any:
        raise expected_exc

    monkeypatch.setattr(km_fs, "WorkspaceRoot", fail_workspace_root)

    with pytest.raises(type(expected_exc)) as exc_info:
        apply_state._read_state_snapshot(state_path, "KEEPER_TEST_STATE")
    assert exc_info.value is expected_exc

    with pytest.raises(type(expected_exc)) as load_exc_info:
        ApplyStateRegistry.load(state_path)
    assert load_exc_info.value is expected_exc


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: ValueError("persistent state unreadable: FileNotFoundError"),
        lambda: FileNotFoundError(errno.ENOENT, "bare non-leaf file not found"),
        lambda: PermissionError(errno.EACCES, "state file access denied"),
        lambda: OSError(errno.EIO, "state file I/O error"),
        lambda: IsADirectoryError(errno.EISDIR, "state path is a directory"),
        lambda: NotADirectoryError(errno.ENOTDIR, "state parent is not a directory"),
    ],
    ids=[
        "value-error-fnf-msg",
        "bare-file-not-found",
        "permission-error",
        "io-error",
        "is-a-dir",
        "not-a-dir",
    ],
)
def test_non_leaf_read_errors_propagate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc_factory: Any,
) -> None:
    state_path = tmp_path / "state.json"
    _make_populated_registry(state_path)
    expected_exc = exc_factory()

    def fail_read(*args: Any, **kwargs: Any) -> Any:
        raise expected_exc

    monkeypatch.setattr(km_fs, "read_bytes_with_stat", fail_read)

    with pytest.raises(type(expected_exc)) as exc_info:
        apply_state._read_state_snapshot(state_path, "KEEPER_TEST_STATE")
    assert exc_info.value is expected_exc

    with km_fs.WorkspaceRoot(tmp_path, label="persistent state") as root:
        with pytest.raises(type(expected_exc)) as in_root_exc_info:
            apply_state._read_state_snapshot_in_root(root, "state.json", "KEEPER_TEST_STATE")
        assert in_root_exc_info.value is expected_exc


def test_missing_subdir_inside_valid_root_fails_closed(tmp_path: Path) -> None:
    with km_fs.WorkspaceRoot(tmp_path, label="persistent state") as root:
        with pytest.raises(ValueError, match="parent directory unavailable"):
            apply_state._read_state_snapshot_in_root(
                root, "missing-subdir/state.json", "KEEPER_TEST_STATE"
            )
        with pytest.raises(ValueError, match="parent directory unavailable"):
            ApplyStateRegistry.load_in_root(root, "missing-subdir/state.json")


def test_real_missing_leaf_raises_typed_missing_leaf_error(tmp_path: Path) -> None:
    with km_fs.WorkspaceRoot(tmp_path, label="persistent state") as root:
        with pytest.raises(km_fs.MissingLeafError):
            km_fs.read_bytes_with_stat(root, "absent.json", label="persistent state")


def test_no_dirfd_absent_leaf_returns_empty_and_missing_parent_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(km_fs, "_dir_fd_available", lambda: False)
    monkeypatch.setattr(km_fs._win_ntfs, "is_available", lambda: False)

    missing_leaf = tmp_path / "state.json"
    assert apply_state._read_state_snapshot(missing_leaf, "KEEPER_TEST_STATE") is None
    assert ApplyStateRegistry.load(missing_leaf).mappings == {}

    missing_parent = tmp_path / "no-such-dir" / "state.json"
    with pytest.raises(ValueError, match="unreadable: FileNotFoundError"):
        apply_state._read_state_snapshot(missing_parent, "KEEPER_TEST_STATE")
