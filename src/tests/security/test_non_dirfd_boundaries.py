"""Regression tests for non-dir_fd / Windows-style filesystem boundary fallbacks."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from keeper_manifest.core import apply_state
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.lock import FileLock
from keeper_manifest.core.path_guard import (
    atomic_write_text,
    ensure_private_dir,
    is_reparse_point_stat,
    is_symlink_or_junction,
    open_dir_fd_no_follow,
    open_dir_path_no_follow,
)


def _disable_dir_fd(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "supports_dir_fd", set())


def test_reparse_point_stat_detects_windows_junction_attribute() -> None:
    fake_reparse = SimpleNamespace(
        st_mode=stat.S_IFDIR | 0o700,
        st_file_attributes=getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400),
    )
    fake_regular = SimpleNamespace(
        st_mode=stat.S_IFDIR | 0o700,
        st_file_attributes=0,
    )
    assert is_reparse_point_stat(fake_reparse) is True  # type: ignore[arg-type]
    assert is_reparse_point_stat(fake_regular) is False  # type: ignore[arg-type]


def test_is_symlink_or_junction_detects_reparse_point_without_is_junction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "dir"
    target.mkdir()
    real_lstat = os.lstat

    def fake_lstat(path: os.PathLike[str] | str, *args: object, **kwargs: object) -> object:
        if Path(path) == target:
            return SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o700,
                st_file_attributes=getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400),
            )
        return real_lstat(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.delattr(Path, "is_junction", raising=False)
    assert is_symlink_or_junction(target) is True


def test_open_dir_fd_no_follow_fails_closed_without_dir_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _disable_dir_fd(monkeypatch)
    with pytest.raises(ValueError, match="dir_fd is not supported"):
        open_dir_fd_no_follow(tmp_path, dir_flags=0, o_nofollow=0, label="workspace")


def test_open_dir_path_no_follow_rejects_traversal_and_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _disable_dir_fd(monkeypatch)
    canonical, st = open_dir_path_no_follow(tmp_path, label="workspace")
    assert stat.S_ISDIR(st.st_mode)
    assert canonical.exists()

    with pytest.raises(ValueError, match="invalid workspace root"):
        open_dir_path_no_follow(tmp_path / ".." / tmp_path.name, label="workspace")

    target = tmp_path / "real"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="symlink or junction"):
        open_dir_path_no_follow(link, label="workspace")
    with pytest.raises(ValueError, match="symlink or junction"):
        open_dir_path_no_follow(link / "child", label="workspace")


def test_typed_root_roundtrip_and_rejections_without_dir_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _disable_dir_fd(monkeypatch)
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("top-secret", encoding="utf-8")

    ws = tmp_path / "ws"
    ws.mkdir()
    nested_link = ws / "linked_dir"
    nested_link.symlink_to(outside)
    file_link = ws / "linked_file.txt"
    file_link.symlink_to(secret)
    hard_target = ws / "orig.txt"
    hard_target.write_text("orig", encoding="utf-8")
    hard_link = ws / "hard.txt"
    os.link(hard_target, hard_link)

    with km_fs.WorkspaceRoot(ws, label="ws") as root:
        assert root.dir_fd is None
        km_fs.mkdir(root, "sub/deep", mode=0o700)
        km_fs.write_text_atomic(root, "sub/deep/hello.txt", "world", mode=0o600)
        assert km_fs.read_text(root, "sub/deep/hello.txt") == "world"
        assert km_fs.exists(root, "sub/deep/hello.txt") is True
        assert km_fs.exists(root, "sub/deep/missing.txt") is False
        km_fs.assert_regular_or_missing_no_follow(root, "sub/deep/hello.txt")
        km_fs.assert_path_matches_root(root, ws)
        km_fs.assert_path_matches_entry(root, "sub/deep/hello.txt", ws / "sub/deep/hello.txt")
        assert Path("sub/deep/hello.txt") in km_fs.iter_regular_files_no_follow(root)

        with pytest.raises(ValueError, match="symlink or junction"):
            km_fs.read_bytes(root, "linked_dir/secret.txt")
        with pytest.raises(ValueError, match="symlink"):
            km_fs.read_bytes(root, "linked_file.txt")
        with pytest.raises(ValueError, match="hardlink"):
            km_fs.read_bytes_with_stat(root, "hard.txt", reject_hardlinks=True)
        with pytest.raises(ValueError, match="symlink"):
            km_fs.write_bytes_atomic(root, "linked_dir/pwn.txt", b"x")
        with pytest.raises(ValueError, match="non-regular|symlink"):
            km_fs.unlink_if_exists(root, "linked_file.txt")
        with pytest.raises(ValueError, match="escapes root|\\.\\."):
            km_fs.read_bytes(root, "../outside/secret.txt")

        assert km_fs.unlink_if_exists(root, "sub/deep/hello.txt") is True
        assert km_fs.exists(root, "sub/deep/hello.txt") is False

        clone = root.clone_pinned()
        assert clone.dir_fd is None
        assert clone.root_stat().st_ino == root.root_stat().st_ino
        clone.close()


def test_apply_state_and_lock_work_without_dir_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _disable_dir_fd(monkeypatch)
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")

    with km_fs.WorkspaceRoot(tmp_path, label="lock-ws") as root:
        lock = FileLock.in_root(root, manifest.name, timeout_seconds=1)
        try:
            info = lock.acquire()
            assert info.manifest_hash
            with pytest.raises(Exception, match="held"):
                lock2 = FileLock(manifest, timeout_seconds=0)
                lock2.acquire()
        finally:
            lock.close()

    state = tmp_path / "state.json"
    apply_state._write_state_snapshot(state, {"k": 1}, "KEEPER_TEST_STATE")
    assert apply_state._read_state_snapshot(state, "KEEPER_TEST_STATE") == {"k": 1}

    # Existing state directory where root open fails must fail closed, not return None.
    def fail_open_path(*args: object, **kwargs: object) -> tuple[Path, os.stat_result]:
        raise ValueError("persistent state unreadable: FileNotFoundError")

    monkeypatch.setattr(km_fs, "open_dir_path_no_follow", fail_open_path)
    monkeypatch.setattr(km_fs._win_ntfs, "open_dir_handle_no_follow", fail_open_path)
    with pytest.raises(ValueError, match="persistent state unreadable"):
        apply_state._read_state_snapshot(state, "KEEPER_TEST_STATE")


def test_atomic_write_and_ensure_private_dir_without_dir_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _disable_dir_fd(monkeypatch)
    private = tmp_path / "a" / "b"
    assert ensure_private_dir(private, root=tmp_path) == private
    out = private / "cfg.json"
    atomic_write_text(out, '{"ok": true}', mode=0o600, root=tmp_path)
    assert out.read_text(encoding="utf-8") == '{"ok": true}'

    audit_parent = tmp_path / "audit_dir"
    audit_root = km_fs.open_audit_sink_root(audit_parent, supports_dir_fd=False)
    try:
        assert audit_root.dir_fd is None
        km_fs.write_text_atomic(audit_root, "audit.log", "line\n", mode=0o600)
        assert km_fs.read_text(audit_root, "audit.log") == "line\n"
    finally:
        audit_root.close()


def test_rmtree_no_follow_without_dir_fd_preserves_symlink_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _disable_dir_fd(monkeypatch)
    outside = tmp_path / "keep"
    outside.mkdir()
    keep_file = outside / "precious.txt"
    keep_file.write_text("safe", encoding="utf-8")

    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "escape").symlink_to(outside)
    (victim / "normal.txt").write_text("bye", encoding="utf-8")

    km_fs.rmtree_no_follow(victim, ignore_errors=False)
    assert not victim.exists()
    assert keep_file.read_text(encoding="utf-8") == "safe"


def test_open_confined_regular_fd_without_dir_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.core.resource_limits import ResourceLimitError, read_bytes_confined

    _disable_dir_fd(monkeypatch)
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.yaml"
    secret.write_text("secret: 1\n", encoding="utf-8")

    ws = tmp_path / "ws"
    ws.mkdir()
    ok = ws / "nested" / "manifest.yaml"
    ok.parent.mkdir()
    ok.write_text("schema: keeper-vault.v1\n", encoding="utf-8")
    (ws / "dir_link").symlink_to(outside)
    (ws / "file_link.yaml").symlink_to(secret)

    from keeper_manifest.core import resource_limits as rl

    # Direct fallback test verifies non-dir_fd confinement; POSIX without dir_fd fails closed.
    rel_parts = rl._relative_parts_under_root(ok, ws)
    canonical, fd = rl._open_confined_regular_fd_fallback(ws, rel_parts, label="manifest")
    try:
        assert canonical == ok
        assert b"keeper-vault.v1" in os.read(fd, 1024)
    finally:
        os.close(fd)

    with pytest.raises(ResourceLimitError, match="path outside workspace root"):
        rl._relative_parts_under_root(secret, ws)
    with pytest.raises(ResourceLimitError, match="symlink or junction"):
        rl._open_confined_regular_fd_fallback(
            ws, rl._relative_parts_under_root(ws / "dir_link" / "secret.yaml", ws), label="manifest"
        )
    with pytest.raises(ResourceLimitError, match="symlink or junction"):
        rl._open_confined_regular_fd_fallback(
            ws, rl._relative_parts_under_root(ws / "file_link.yaml", ws), label="manifest"
        )
    if os.name != "nt":
        with pytest.raises(ResourceLimitError, match="not supported"):
            read_bytes_confined(ws, ok, max_bytes=1024, label="manifest", limit_name="L")


def test_open_locked_binary_no_trunc_before_verify_and_iter_rejects_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _disable_dir_fd(monkeypatch)
    ws = tmp_path / "ws"
    ws.mkdir()
    existing = ws / "data.bin"
    existing.write_bytes(b"keep-me")
    link = ws / "link.bin"
    link.symlink_to(existing)

    with km_fs.WorkspaceRoot(ws, label="ws") as root:
        assert root.dir_fd is None
        with pytest.raises(ValueError, match="symlink"):
            with km_fs.open_locked_binary(root, "link.bin", mode="wb"):
                pass
        assert existing.read_bytes() == b"keep-me"

        with km_fs.open_locked_binary(root, "data.bin", mode="wb") as fh:
            fh.write(b"new")
        assert existing.read_bytes() == b"new"

        with km_fs.open_locked_binary(root, "created.bin", mode="wb") as fh:
            fh.write(b"fresh")
        assert (ws / "created.bin").read_bytes() == b"fresh"

        # Non-dir_fd open_locked_binary must not pass os.O_TRUNC directly to os.open.
        seen_flags: list[int] = []
        orig_open = os.open

        def spy_open(path: object, flags: int, *args: object, **kwargs: object) -> int:
            seen_flags.append(flags)
            return orig_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(os, "open", spy_open)
        with km_fs.open_locked_binary(root, "data.bin", mode="wb") as fh:
            fh.write(b"safe")
        assert all((f & os.O_TRUNC) == 0 for f in seen_flags)
        assert existing.read_bytes() == b"safe"

        # Closed root must refuse iter_regular_files_no_follow.
        root.close()
        with pytest.raises(RuntimeError, match="closed"):
            km_fs.iter_regular_files_no_follow(root)


def _dir_has_bytes(directory: Path, needle: bytes) -> bool:
    for entry in directory.iterdir():
        try:
            if entry.is_file() and (needle in entry.read_bytes() or entry.stat().st_size > 0):
                return True
        except OSError:
            continue
    return False


def test_write_bytes_atomic_fallback_refuses_parent_swap_before_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Swapping root/child -> symlink to outside at temp open must write 0 bytes."""
    _disable_dir_fd(monkeypatch)
    monkeypatch.setattr(km_fs._win_ntfs, "is_available", lambda: False)

    outside = tmp_path / "outside"
    outside.mkdir()
    ws = tmp_path / "ws"
    child = ws / "child"
    child.mkdir(parents=True)

    canary = b"CANARY-PROOF"
    parent_swapped = False
    outside_secret_observed = False
    fsync_called = False
    real_open = os.open
    real_fsync = os.fsync

    def swap_on_tmp_open(path: object, flags: int, *args: object, **kwargs: object) -> int:
        nonlocal parent_swapped
        p = Path(os.fspath(path))  # type: ignore[arg-type]
        if not parent_swapped and p.parent == child and p.name.endswith(".tmp"):
            parent_swapped = True
            child.rename(ws / "child-old")
            child.symlink_to(outside, target_is_directory=True)
        return real_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    def spy_fsync(fd: int) -> None:
        nonlocal outside_secret_observed, fsync_called
        fsync_called = True
        if _dir_has_bytes(outside, canary):
            outside_secret_observed = True
        real_fsync(fd)

    monkeypatch.setattr(os, "open", swap_on_tmp_open)
    monkeypatch.setattr(os, "fsync", spy_fsync)

    with km_fs.WorkspaceRoot(ws, label="ws") as root:
        assert root.dir_fd is None
        with pytest.raises(ValueError, match="parent directory changed|symlink|junction"):
            km_fs.write_bytes_atomic(root, "child/secret", canary)

    assert parent_swapped is True
    assert fsync_called is False
    assert outside_secret_observed is False
    assert _dir_has_bytes(outside, canary) is False
    assert list(outside.iterdir()) == []


def test_write_text_atomic_fallback_refuses_parent_swap_before_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """path_guard.write_text_atomic_fallback must write 0 bytes on parent swap."""
    from keeper_manifest.core import path_guard as pg

    _disable_dir_fd(monkeypatch)
    monkeypatch.setattr(km_fs._win_ntfs, "is_available", lambda: False)

    outside = tmp_path / "outside"
    outside.mkdir()
    ws = tmp_path / "ws"
    child = ws / "child"
    child.mkdir(parents=True)

    canary = "CANARY-PROOF"
    parent_swapped = False
    outside_secret_observed = False
    fsync_called = False
    real_open = os.open
    real_fsync = os.fsync

    def swap_on_tmp_open(path: object, flags: int, *args: object, **kwargs: object) -> int:
        nonlocal parent_swapped
        p = Path(os.fspath(path))  # type: ignore[arg-type]
        if not parent_swapped and p.parent == child and p.name.endswith(".tmp"):
            parent_swapped = True
            child.rename(ws / "child-old")
            child.symlink_to(outside, target_is_directory=True)
        return real_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    def spy_fsync(fd: int) -> None:
        nonlocal outside_secret_observed, fsync_called
        fsync_called = True
        if _dir_has_bytes(outside, canary.encode("utf-8")):
            outside_secret_observed = True
        real_fsync(fd)

    monkeypatch.setattr(os, "open", swap_on_tmp_open)
    monkeypatch.setattr(os, "fsync", spy_fsync)

    with pytest.raises(ValueError, match="parent directory changed|symlink|junction"):
        pg.write_text_atomic_fallback(child / "secret", canary, root=ws)

    assert parent_swapped is True
    assert fsync_called is False
    assert outside_secret_observed is False
    assert _dir_has_bytes(outside, canary.encode("utf-8")) is False
    assert list(outside.iterdir()) == []


@pytest.mark.skipif(os.name != "nt", reason="native Windows NTFS handle-relative test")
def test_win_ntfs_handle_relative_blocks_junction_swap_escape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Native Windows: swapping root/child -> NTFS junction mid-write never touches outside."""
    import subprocess

    outside = tmp_path / "outside"
    outside.mkdir()
    ws = tmp_path / "ws"
    child = ws / "child"
    child.mkdir(parents=True)
    child_old = ws / "child-old"

    swapped = False
    real_write_child = km_fs._win_ntfs.write_child_bytes_atomic

    def swap_before_nt_create(
        parent_handle: int,
        leaf: str,
        tmp_name: str,
        data: bytes,
        *,
        label: str = "output",
    ) -> None:
        nonlocal swapped
        if not swapped:
            swapped = True
            child.rename(child_old)
            subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(child), str(outside)],
                check=True,
                capture_output=True,
            )
        real_write_child(parent_handle, leaf, tmp_name, data, label=label)

    monkeypatch.setattr(km_fs._win_ntfs, "write_child_bytes_atomic", swap_before_nt_create)

    with km_fs.WorkspaceRoot(ws, label="ws") as root:
        assert root._win_handle is not None
        km_fs.write_bytes_atomic(root, "child/secret", b"CANARY-PROOF")

    assert swapped is True
    # Pinned handle stayed on the original directory inode (now child-old); outside is untouched.
    assert list(outside.iterdir()) == []
    assert (child_old / "secret").read_bytes() == b"CANARY-PROOF"

    # Subsequent walk of the replaced junction must fail closed.
    with km_fs.WorkspaceRoot(ws, label="ws") as root:
        with pytest.raises(ValueError, match="symlink or junction"):
            km_fs.write_bytes_atomic(root, "child/escape", b"NOPE")
        with pytest.raises(ValueError, match="symlink or junction"):
            km_fs.read_bytes(root, "child/escape")
    assert list(outside.iterdir()) == []


def test_win_ntfs_sid_sddl_and_dacl_validation_helpers() -> None:
    ntfs = km_fs._win_ntfs
    user_sid = "S-1-5-21-1000-2000-3000-1001"

    assert ntfs._validate_sid_string(user_sid) == user_sid
    assert ntfs._validate_sid_string("S-1-5-18") == "S-1-5-18"
    assert ntfs._validate_sid_string("S-1-5-32-544") == "S-1-5-32-544"
    for bad in ("", "S-1-", "S-1--5", "S-1-5-", "S-2-5-18", "S-1-5-18;bad", "SY"):
        with pytest.raises(PermissionError, match="invalid Windows SID"):
            ntfs._validate_sid_string(bad)

    assert ntfs._allowed_private_sids(user_sid) == frozenset({user_sid, "S-1-5-18", "S-1-5-32-544"})
    assert (
        ntfs._private_sddl(user_sid, is_dir=True)
        == f"D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    )
    assert (
        ntfs._private_sddl(user_sid, is_dir=False)
        == f"D:P(A;;FA;;;{user_sid})(A;;FA;;;SY)(A;;FA;;;BA)"
    )

    good_aces = [
        (0, user_sid),
        (0, "S-1-5-18"),
        (0, "S-1-5-32-544"),
        (1, "S-1-1-0"),  # deny ACE cannot widen access
    ]
    ntfs._validate_dacl_snapshot(
        owner_sid=user_sid,
        current_user_sid=user_sid,
        dacl_present=True,
        is_protected=True,
        aces=good_aces,
        require_protected=True,
        label="test dir",
    )
    ntfs._validate_dacl_snapshot(
        owner_sid=user_sid,
        current_user_sid=user_sid,
        dacl_present=True,
        is_protected=False,
        aces=good_aces,
        require_protected=False,
        label="existing dir",
    )

    with pytest.raises(PermissionError, match="NULL DACL"):
        ntfs._validate_dacl_snapshot(
            owner_sid=user_sid,
            current_user_sid=user_sid,
            dacl_present=False,
            is_protected=True,
            aces=[],
            require_protected=False,
            label="null dir",
        )

    with pytest.raises(PermissionError, match="SE_DACL_PROTECTED"):
        ntfs._validate_dacl_snapshot(
            owner_sid=user_sid,
            current_user_sid=user_sid,
            dacl_present=True,
            is_protected=False,
            aces=good_aces,
            require_protected=True,
            label="unprotected file",
        )

    for bad_sid in ("S-1-5-32-545", "S-1-1-0", "S-1-5-11", "S-1-5-21-1-2-3-9999"):
        with pytest.raises(PermissionError, match=bad_sid):
            ntfs._validate_dacl_snapshot(
                owner_sid=user_sid,
                current_user_sid=user_sid,
                dacl_present=True,
                is_protected=True,
                aces=[(0, user_sid), (0, bad_sid)],
                require_protected=True,
                label="broad dir",
            )

    with pytest.raises(PermissionError, match="unsupported access-allowing ACE type 9"):
        ntfs._validate_dacl_snapshot(
            owner_sid=user_sid,
            current_user_sid=user_sid,
            dacl_present=True,
            is_protected=True,
            aces=[(0, user_sid), (9, "")],
            require_protected=True,
            label="callback ace dir",
        )

    untrusted_owner = "S-1-5-21-9999-8888-7777-5555"
    with pytest.raises(PermissionError, match=f"untrusted Windows principal.*{untrusted_owner}"):
        ntfs._validate_dacl_snapshot(
            owner_sid=untrusted_owner,
            current_user_sid=user_sid,
            dacl_present=True,
            is_protected=True,
            aces=good_aces,
            require_protected=True,
            label="untrusted owner dir",
        )
    with pytest.raises(PermissionError, match=f"untrusted Windows principal.*{untrusted_owner}"):
        ntfs._validate_dacl_snapshot(
            owner_sid=untrusted_owner,
            current_user_sid=user_sid,
            dacl_present=True,
            is_protected=False,
            aces=good_aces,
            require_protected=False,
            label="untrusted existing owner leaf",
        )


def test_win_ntfs_dacl_ancestor_chain_evaluator() -> None:
    ntfs = km_fs._win_ntfs
    user_sid = "S-1-5-21-1000-2000-3000-1001"
    untrusted_owner = "S-1-5-21-9999-8888-7777-5555"
    trusted_aces = ((0, user_sid), (0, "S-1-5-18"), (0, "S-1-5-32-544"))
    broad_aces = ((0, user_sid), (0, "S-1-5-32-545"))

    snap = ntfs._DaclSnapshot

    # 1. Unprotected child + untrusted ancestor owner or ACE -> rejected.
    unprot_child = snap("child", user_sid, True, False, trusted_aces)
    with pytest.raises(PermissionError, match="S-1-5-32-545"):
        ntfs._validate_dacl_chain(
            target=unprot_child,
            ancestors_nearest_first=[
                snap("parent", user_sid, True, False, broad_aces),
                snap("root", user_sid, True, True, trusted_aces),
            ],
            current_user_sid=user_sid,
            require_protected=False,
            reached_volume_root=True,
        )
    with pytest.raises(PermissionError, match=f"untrusted Windows principal.*{untrusted_owner}"):
        ntfs._validate_dacl_chain(
            target=unprot_child,
            ancestors_nearest_first=[
                snap("parent", untrusted_owner, True, True, trusted_aces),
            ],
            current_user_sid=user_sid,
            require_protected=False,
            reached_volume_root=False,
        )

    # 2. Unprotected child + trusted ancestor chain reaching is_protected=True -> accepted
    #    even when higher ancestors above the protected boundary are broad.
    ntfs._validate_dacl_chain(
        target=unprot_child,
        ancestors_nearest_first=[
            snap("parent", user_sid, True, False, trusted_aces),
            snap("profile", "S-1-5-32-544", True, True, trusted_aces),
            snap("C:\\", "S-1-5-18", True, False, broad_aces),
        ],
        current_user_sid=user_sid,
        require_protected=False,
        reached_volume_root=True,
    )

    # 3. Unprotected child reaching untrusted volume root -> rejected;
    #    reaching trusted volume root -> accepted; failing to reach boundary/root -> rejected.
    with pytest.raises(PermissionError, match="S-1-5-32-545"):
        ntfs._validate_dacl_chain(
            target=unprot_child,
            ancestors_nearest_first=[
                snap("parent", user_sid, True, False, trusted_aces),
                snap("C:\\", "S-1-5-18", True, False, broad_aces),
            ],
            current_user_sid=user_sid,
            require_protected=False,
            reached_volume_root=True,
        )
    ntfs._validate_dacl_chain(
        target=unprot_child,
        ancestors_nearest_first=[
            snap("parent", user_sid, True, False, trusted_aces),
            snap("C:\\", "S-1-5-18", True, False, trusted_aces),
        ],
        current_user_sid=user_sid,
        require_protected=False,
        reached_volume_root=True,
    )
    with pytest.raises(PermissionError, match="did not reach a protected boundary"):
        ntfs._validate_dacl_chain(
            target=unprot_child,
            ancestors_nearest_first=[snap("parent", user_sid, True, False, trusted_aces)],
            current_user_sid=user_sid,
            require_protected=False,
            reached_volume_root=False,
        )
    with pytest.raises(PermissionError, match="maximum verification depth"):
        ntfs._validate_dacl_chain(
            target=unprot_child,
            ancestors_nearest_first=[
                snap(f"d{i}", user_sid, True, False, trusted_aces) for i in range(5)
            ],
            current_user_sid=user_sid,
            require_protected=False,
            reached_volume_root=True,
            max_depth=4,
        )

    # 4. Protected child under untrusted parent (with own trusted owner & DACL) -> accepted.
    prot_child = snap("prot_child", user_sid, True, True, trusted_aces)
    ntfs._validate_dacl_chain(
        target=prot_child,
        ancestors_nearest_first=[
            snap("public_parent", untrusted_owner, True, False, broad_aces),
        ],
        current_user_sid=user_sid,
        require_protected=False,
        reached_volume_root=False,
    )


def test_win_ntfs_owner_rights_ace_requires_trusted_owner() -> None:
    ntfs = km_fs._win_ntfs
    user_sid = "S-1-5-21-1000-2000-3000-1001"
    admins_sid = "S-1-5-32-544"
    system_sid = "S-1-5-18"
    owner_rights_sid = "S-1-3-4"
    users_sid = "S-1-5-32-545"
    untrusted_owner = "S-1-5-21-9999-8888-7777-5555"
    snap = ntfs._DaclSnapshot

    # Trusted owner + S-1-3-4 (OWNER RIGHTS) ACE -> accepted (typical Windows temp dir ACL).
    for trusted_owner in (user_sid, admins_sid, system_sid):
        ntfs._validate_dacl_snapshot(
            owner_sid=trusted_owner,
            current_user_sid=user_sid,
            dacl_present=True,
            is_protected=True,
            aces=[(0, owner_rights_sid), (0, admins_sid), (0, system_sid)],
            require_protected=True,
            label="owner-rights trusted dir",
        )

    # Untrusted owner + S-1-3-4 ACE -> rejected even with no other untrusted ACEs.
    with pytest.raises(PermissionError, match=f"untrusted Windows principal.*{untrusted_owner}"):
        ntfs._validate_dacl_snapshot(
            owner_sid=untrusted_owner,
            current_user_sid=user_sid,
            dacl_present=True,
            is_protected=True,
            aces=[(0, owner_rights_sid), (0, admins_sid), (0, system_sid)],
            require_protected=True,
            label="owner-rights untrusted owner",
        )

    # S-1-3-4 itself must never be accepted as the owner SID.
    with pytest.raises(PermissionError, match=f"untrusted Windows principal.*{owner_rights_sid}"):
        ntfs._validate_dacl_snapshot(
            owner_sid=owner_rights_sid,
            current_user_sid=user_sid,
            dacl_present=True,
            is_protected=True,
            aces=[(0, owner_rights_sid), (0, admins_sid)],
            require_protected=True,
            label="owner-rights as owner",
        )

    # Trusted owner + S-1-3-4 + broad principal (BUILTIN\Users, Everyone, Auth Users) -> rejected.
    for bad_sid in (users_sid, "S-1-1-0", "S-1-5-11"):
        with pytest.raises(PermissionError, match=bad_sid):
            ntfs._validate_dacl_snapshot(
                owner_sid=admins_sid,
                current_user_sid=user_sid,
                dacl_present=True,
                is_protected=True,
                aces=[(0, owner_rights_sid), (0, admins_sid), (0, bad_sid)],
                require_protected=True,
                label="owner-rights plus broad ace",
            )

    # Chain semantics: unprotected child under protected ancestor with trusted owner + S-1-3-4
    # succeeds, while untrusted owner + S-1-3-4 on that ancestor fails closed.
    child = snap("child", user_sid, True, False, ((0, user_sid), (0, admins_sid)))
    ntfs._validate_dacl_chain(
        target=child,
        ancestors_nearest_first=[
            snap("prot_parent", admins_sid, True, True, ((0, owner_rights_sid), (0, admins_sid)))
        ],
        current_user_sid=user_sid,
        require_protected=False,
        reached_volume_root=True,
    )
    with pytest.raises(PermissionError, match=f"untrusted Windows principal.*{untrusted_owner}"):
        ntfs._validate_dacl_chain(
            target=child,
            ancestors_nearest_first=[
                snap(
                    "prot_parent",
                    untrusted_owner,
                    True,
                    True,
                    ((0, owner_rights_sid), (0, admins_sid)),
                )
            ],
            current_user_sid=user_sid,
            require_protected=False,
            reached_volume_root=True,
        )


def test_missing_leaf_vs_root_and_parent_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing_root = tmp_path / "does-not-exist"
    with pytest.raises(ValueError, match="unreadable"):
        km_fs.WorkspaceRoot(missing_root, label="ws")

    ws = tmp_path / "ws"
    ws.mkdir()
    with km_fs.WorkspaceRoot(ws, label="ws") as root:
        with pytest.raises(km_fs.MissingLeafError):
            km_fs.read_bytes(root, "absent.txt")
        with pytest.raises(FileNotFoundError):
            km_fs.read_bytes(root, "absent.txt")
        with pytest.raises(ValueError, match="parent directory unavailable"):
            km_fs.read_bytes(root, "no-such-dir/absent.txt")

    _disable_dir_fd(monkeypatch)
    with pytest.raises(ValueError, match="unreadable"):
        km_fs.WorkspaceRoot(missing_root, label="ws")
    with km_fs.WorkspaceRoot(ws, label="ws") as root:
        with pytest.raises(km_fs.MissingLeafError):
            km_fs.read_bytes(root, "absent.txt")
        with pytest.raises(ValueError, match="parent directory unavailable"):
            km_fs.read_bytes(root, "no-such-dir/absent.txt")


def _ps_acl_info(target: Path) -> tuple[bool, list[str]]:
    import json
    import subprocess

    script = (
        f"$a = Get-Acl -LiteralPath '{target}'; "
        "$sids = @($a.Access | Where-Object { $_.AccessControlType -eq 'Allow' } | "
        "ForEach-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }); "
        "@{ protected = [bool]$a.AreAccessRulesProtected; sids = $sids } | ConvertTo-Json -Compress"
    )
    res = subprocess.run(
        ["powershell", "-NoProfile", "-Command", script],
        check=True,
        capture_output=True,
        text=True,
    )
    data = json.loads(res.stdout.strip())
    sids = data["sids"]
    if isinstance(sids, str):
        sids = [sids]
    return bool(data["protected"]), [str(s) for s in sids]


def _grant_users_rx_inheritable(target: Path) -> None:
    import subprocess

    subprocess.run(
        ["icacls", str(target), "/grant", "*S-1-5-32-545:(OI)(CI)(RX)"],
        check=True,
        capture_output=True,
        text=True,
    )


@pytest.mark.skipif(os.name != "nt", reason="native Windows NTFS private DACL test")
def test_win_ntfs_private_dacl_under_public_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Private dirs and atomic files under a Users-readable parent stay protected and private."""
    from keeper_manifest.core import path_guard as pg

    users_sid = "S-1-5-32-545"
    public_parent = tmp_path / "public_parent"
    public_parent.mkdir()
    _grant_users_rx_inheritable(public_parent)
    parent_protected, parent_sids = _ps_acl_info(public_parent)
    assert users_sid in parent_sids
    assert parent_protected is False or users_sid in parent_sids

    # 1. Newly created OperatorOutputRoot under public_parent.
    out_dir = public_parent / "operator_out"
    with km_fs.OperatorOutputRoot(out_dir, label="tenant export") as out_root:
        assert out_root._win_handle is not None
        km_fs.write_bytes_atomic(out_root, "export.yaml", b"ok: true\n", mode=0o600)
    out_prot, out_sids = _ps_acl_info(out_dir)
    assert out_prot is True
    assert users_sid not in out_sids
    file_prot, file_sids = _ps_acl_info(out_dir / "export.yaml")
    assert file_prot is True
    assert users_sid not in file_sids

    # 2. Newly created state root, audit sink root, and PrivateTempRoot.
    state_dir = public_parent / "state_root"
    with km_fs.open_private_state_root(state_dir, label="persistent state"):
        pass
    st_prot, st_sids = _ps_acl_info(state_dir)
    assert st_prot is True
    assert users_sid not in st_sids

    audit_dir = public_parent / "audit_root"
    with km_fs.open_audit_sink_root(audit_dir, label="audit sink"):
        pass
    au_prot, au_sids = _ps_acl_info(audit_dir)
    assert au_prot is True
    assert users_sid not in au_sids

    with km_fs.private_temp_root(prefix="km-acl-") as tmp_root:
        t_prot, t_sids = _ps_acl_info(tmp_root.path)
        assert t_prot is True
        assert users_sid not in t_sids

    # 3. WorkspaceRoot write_bytes_atomic (fresh file + temp file checked before rename).
    ws = public_parent / "ws"
    ws.mkdir()
    temp_checks: list[tuple[bool, list[str]]] = []
    real_rename = km_fs._win_ntfs._rename_handle_in_dir

    def spy_rename(
        file_handle: int, dst_dir_handle: int, new_name: str, *, label: str = "output"
    ) -> None:
        child_dir = ws / "child"
        tmps = list(child_dir.glob("*.tmp"))
        assert len(tmps) == 1
        temp_checks.append(_ps_acl_info(tmps[0]))
        real_rename(file_handle, dst_dir_handle, new_name, label=label)

    monkeypatch.setattr(km_fs._win_ntfs, "_rename_handle_in_dir", spy_rename)
    with km_fs.WorkspaceRoot(ws, label="ws") as ws_root:
        km_fs.write_bytes_atomic(ws_root, "child/secret.yaml", b"SECRET-1", mode=0o600)

    assert len(temp_checks) == 1
    assert temp_checks[0][0] is True
    assert users_sid not in temp_checks[0][1]
    child_prot, child_sids = _ps_acl_info(ws / "child")
    assert child_prot is True
    assert users_sid not in child_sids
    fresh_prot, fresh_sids = _ps_acl_info(ws / "child" / "secret.yaml")
    assert fresh_prot is True
    assert users_sid not in fresh_sids

    # 4. Overwriting a pre-existing broad-ACL file results in a protected private DACL.
    broad_file = ws / "broad.yaml"
    broad_file.write_bytes(b"old-broad")
    broad_before_prot, broad_before_sids = _ps_acl_info(broad_file)
    assert users_sid in broad_before_sids
    assert broad_before_prot is False
    monkeypatch.setattr(km_fs._win_ntfs, "_rename_handle_in_dir", real_rename)
    with km_fs.WorkspaceRoot(ws, label="ws") as ws_root:
        km_fs.write_bytes_atomic(ws_root, "broad.yaml", b"NEW-PRIVATE", mode=0o600)
    broad_after_prot, broad_after_sids = _ps_acl_info(broad_file)
    assert broad_after_prot is True
    assert users_sid not in broad_after_sids
    assert broad_file.read_bytes() == b"NEW-PRIVATE"

    # 5. path_guard.write_text_atomic_fallback under public_parent produces a protected file.
    fb_file = ws / "fallback.yaml"
    pg.write_text_atomic_fallback(fb_file, "fallback-secret\n", mode=0o600, root=ws)
    fb_prot, fb_sids = _ps_acl_info(fb_file)
    assert fb_prot is True
    assert users_sid not in fb_sids

    # 6. Pre-existing too-open directory fails closed AND leaves its ACL unchanged.
    open_dir = public_parent / "preexisting_open"
    open_dir.mkdir()
    before_open_prot, before_open_sids = _ps_acl_info(open_dir)
    assert users_sid in before_open_sids

    with pytest.raises(PermissionError, match=r"S-1-5-32-545|ACL left unchanged"):
        with km_fs.OperatorOutputRoot(open_dir, label="tenant export"):
            pass
    with pytest.raises(PermissionError, match=r"S-1-5-32-545|ACL left unchanged"):
        with km_fs.open_private_state_root(open_dir, label="persistent state"):
            pass
    with pytest.raises(PermissionError, match=r"S-1-5-32-545|ACL left unchanged"):
        with km_fs.open_audit_sink_root(open_dir, label="audit sink"):
            pass
    with pytest.raises(PermissionError, match=r"S-1-5-32-545|ACL left unchanged"):
        with km_fs.PrivateTempRoot(open_dir, label="private temp"):
            pass

    after_open_prot, after_open_sids = _ps_acl_info(open_dir)
    assert after_open_prot == before_open_prot
    assert sorted(after_open_sids) == sorted(before_open_sids)

    # 7. Protected parent + pre-existing writable leaf with explicit Users RX:
    #    open_locked_binary ('a+b' / 'wb' / 'r+b') and open_regular_rw_no_follow
    #    must fail closed BEFORE writing or truncating, preserving contents and ACL.
    import subprocess

    prot_parent = public_parent / "protected_parent"
    with km_fs.OperatorOutputRoot(prot_parent, label="protected parent") as prot_root:
        broad_leaf = prot_parent / "existing_lock.log"
        broad_leaf.write_bytes(b"KEEP-EXISTING-CONTENT")
        subprocess.run(
            ["icacls", str(broad_leaf), "/grant", "*S-1-5-32-545:(RX)"],
            check=True,
            capture_output=True,
            text=True,
        )
        leaf_before_prot, leaf_before_sids = _ps_acl_info(broad_leaf)
        assert users_sid in leaf_before_sids

        for mode in ("a+b", "wb", "r+b"):
            with pytest.raises(PermissionError, match=r"S-1-5-32-545|ACL left unchanged"):
                with km_fs.open_locked_binary(prot_root, "existing_lock.log", mode=mode):
                    pass
            assert broad_leaf.read_bytes() == b"KEEP-EXISTING-CONTENT"

        with pytest.raises(PermissionError, match=r"S-1-5-32-545|ACL left unchanged"):
            km_fs.open_regular_rw_no_follow(prot_root, "existing_lock.log")
        assert broad_leaf.read_bytes() == b"KEEP-EXISTING-CONTENT"

        leaf_after_prot, leaf_after_sids = _ps_acl_info(broad_leaf)
        assert leaf_after_prot == leaf_before_prot
        assert sorted(leaf_after_sids) == sorted(leaf_before_sids)


@pytest.mark.skipif(os.name != "nt", reason="native Windows NTFS unprotected ancestor holdout")
def test_win_ntfs_unprotected_child_under_public_fails_closed_without_rewrite() -> None:
    """Unprotected child under C:\\Users\\Public with Admin-only ACE must fail closed."""
    import shutil
    import subprocess
    import uuid

    public_root = Path(r"C:\Users\Public")
    if not public_root.is_dir():
        pytest.skip(r"C:\Users\Public unavailable")
    child = public_root / f"km-unprot-anc-{uuid.uuid4().hex}"
    child.mkdir()
    try:
        # Remove inherited ACEs while keeping SE_DACL_PROTECTED=False and granting only BA full control.
        ps_script = (
            f"$p = '{child}'; "
            "$a = New-Object System.Security.AccessControl.DirectorySecurity; "
            "$a.SetAccessRuleProtection($false, $false); "
            "$ba = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544'); "
            "$rule = New-Object System.Security.AccessControl.FileSystemAccessRule("
            "$ba, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'); "
            "$a.AddAccessRule($rule); "
            "Set-Acl -LiteralPath $p -AclObject $a"
        )
        subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            check=True,
            capture_output=True,
            text=True,
        )
        before_prot, before_sids = _ps_acl_info(child)
        assert before_prot is False
        assert "S-1-5-32-544" in before_sids

        with pytest.raises(PermissionError, match=r"ancestor|ACL left unchanged"):
            with km_fs.OperatorOutputRoot(child, label="tenant export"):
                pass

        after_prot, after_sids = _ps_acl_info(child)
        assert after_prot == before_prot
        assert sorted(after_sids) == sorted(before_sids)
    finally:
        shutil.rmtree(child, ignore_errors=True)


@pytest.mark.skipif(os.name != "nt", reason="native Windows NTFS ancestor holdout")
def test_win_ntfs_unprotected_child_protected_vs_modifiable_ancestors(tmp_path: Path) -> None:
    """Enter through OperatorOutputRoot and open_locked_binary on unprotected children."""
    import shutil
    import subprocess
    import uuid

    # 1. Safe unprotected child directory + file inheriting from a protected private parent -> accepted.
    prot_parent = tmp_path / f"km-prot-parent-{uuid.uuid4().hex}"
    with km_fs.OperatorOutputRoot(prot_parent, label="protected parent"):
        safe_child = prot_parent / "inherited_child"
        safe_child.mkdir()
        safe_prot, _ = _ps_acl_info(safe_child)
        assert safe_prot is False
        with km_fs.OperatorOutputRoot(safe_child, label="inherited child") as child_root:
            with km_fs.open_locked_binary(child_root, "safe.log", mode="wb") as fh:
                fh.write(b"SAFE-DATA")
        assert (safe_child / "safe.log").read_bytes() == b"SAFE-DATA"
        after_safe_prot, _ = _ps_acl_info(safe_child)
        assert after_safe_prot is False

    # 2. Unprotected child dir & file under an attacker-modifiable parent -> rejected.
    mod_parent = tmp_path / f"km-mod-parent-{uuid.uuid4().hex}"
    mod_parent.mkdir()
    try:
        subprocess.run(
            ["icacls", str(mod_parent), "/grant", "*S-1-5-32-545:(OI)(CI)(M)"],
            check=True,
            capture_output=True,
            text=True,
        )
        unprot_child = mod_parent / "child"
        unprot_child.mkdir()
        ps_script = (
            f"$p = '{unprot_child}'; "
            "$a = New-Object System.Security.AccessControl.DirectorySecurity; "
            "$a.SetAccessRuleProtection($false, $false); "
            "$ba = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544'); "
            "$rule = New-Object System.Security.AccessControl.FileSystemAccessRule("
            "$ba, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'); "
            "$a.AddAccessRule($rule); "
            "Set-Acl -LiteralPath $p -AclObject $a"
        )
        subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            check=True,
            capture_output=True,
            text=True,
        )
        before_prot, before_sids = _ps_acl_info(unprot_child)
        assert before_prot is False
        with pytest.raises(PermissionError, match=r"ancestor|S-1-5-32-545|ACL left unchanged"):
            with km_fs.OperatorOutputRoot(unprot_child, label="modifiable child"):
                pass
        after_prot, after_sids = _ps_acl_info(unprot_child)
        assert after_prot == before_prot
        assert sorted(after_sids) == sorted(before_sids)

        existing_file = unprot_child / "existing.log"
        existing_file.write_bytes(b"KEEP-ME")
        with km_fs.WorkspaceRoot(unprot_child, label="ws") as ws_root:
            with pytest.raises(PermissionError, match=r"ancestor|S-1-5-32-545|ACL left unchanged"):
                with km_fs.open_locked_binary(ws_root, "existing.log", mode="wb"):
                    pass
        assert existing_file.read_bytes() == b"KEEP-ME"
    finally:
        shutil.rmtree(mod_parent, ignore_errors=True)


def test_workspace_root_confined_abs_and_publish_staged_bundle_unsafe_names(
    tmp_path: Path,
) -> None:
    """Confined absolute paths inside root succeed while escapes/unsafe names fail closed."""
    from pathlib import PurePosixPath

    ws = tmp_path / "ws"
    ws.mkdir()
    inside = ws / "sub" / "hello.txt"
    inside.parent.mkdir()
    inside.write_text("ok", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("nope", encoding="utf-8")

    with km_fs.WorkspaceRoot(ws, label="manifest") as root:
        data, _st = km_fs.read_bytes_with_stat(root, inside, label="manifest")
        assert data == b"ok"
        with pytest.raises(ValueError, match="escapes root"):
            km_fs.read_bytes_with_stat(root, outside, label="manifest")
        for hostile in ("/·0('$", "\\foo", "C:foo", "C:", "\\\\server\\share"):
            with pytest.raises(ValueError):
                root._validate_rel(hostile, check_repo_policy=False)

    bundle_dir = tmp_path / "bundle"
    bundle_dir.mkdir()
    for bad_rel in ("CON", "sub/foo:stream", "bad\x00name"):
        with pytest.raises(ValueError, match=r"rejected|NUL"):
            km_fs.publish_staged_bundle(
                bundle_dir,
                [(PurePosixPath(bad_rel), "x", 0o600)],
                receipt_filename="receipt.json",
                build_receipt=lambda items: ({"items": len(items)}, "{}"),
            )
