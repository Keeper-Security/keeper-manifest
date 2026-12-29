"""Tests for Keeper Manifest distributed apply lock (file-based)."""

import json
import os
import pathlib
import stat
import threading
import time

import pytest

from keeper_manifest.core import lock as lock_module
from keeper_manifest.core.lock import ApplyLockError, FileLock, LockInfo, _manifest_hash


def test_lock_acquire_and_release(tmp_path: object, monkeypatch: pytest.MonkeyPatch) -> None:
    manifest = str(tmp_path) + "/manifest.yaml"
    pathlib.Path(manifest).write_text("family: test\n", encoding="utf-8")
    monkeypatch.setattr(lock_module, "_process_start_stamp", lambda _: "test-start")
    lock_path = pathlib.Path(manifest + ".keeper-manifest-lock")
    lock = FileLock(manifest)
    info = lock.acquire()
    first_ino = lock_path.stat().st_ino
    assert info.holder.endswith(str(os.getpid()))
    assert info.pid == os.getpid()
    assert info.pid_start_time == "test-start"
    lock.release()
    assert lock_path.exists()
    assert lock_path.stat().st_size == 0
    assert lock_path.stat().st_ino == first_ino


def test_lock_context_manager(tmp_path: object) -> None:
    manifest = str(tmp_path) + "/manifest.yaml"
    pathlib.Path(manifest).write_text("family: test\n", encoding="utf-8")
    lock_path = pathlib.Path(manifest + ".keeper-manifest-lock")
    with FileLock(manifest) as info:
        assert info is not None
    assert lock_path.exists()
    assert lock_path.stat().st_size == 0


def test_double_acquire_raises(tmp_path: object) -> None:
    manifest = str(tmp_path) + "/manifest.yaml"
    pathlib.Path(manifest).write_text("family: test\n", encoding="utf-8")
    lock1 = FileLock(manifest)
    lock2 = FileLock(manifest)
    lock1.acquire()
    try:
        with pytest.raises(ApplyLockError, match="held by"):
            lock2.acquire()
    finally:
        lock1.release()


def test_lock_released_on_exception(tmp_path: object) -> None:
    """Lock file must be cleaned up even if the body raises."""
    manifest = str(tmp_path / "manifest.yaml")
    pathlib.Path(manifest).write_text("family: test\n")
    lock = FileLock(manifest)
    try:
        with lock:
            raise ValueError("simulate apply failure")
    except ValueError:
        pass
    lock_path = pathlib.Path(manifest + ".keeper-manifest-lock")
    assert lock_path.exists()
    assert lock_path.stat().st_size == 0


def test_lock_info_round_trip_dict():
    """LockInfo serializes to flat strings and reconstructs via from_dict."""
    info = LockInfo(
        holder="host:123",
        acquired_at=1000.5,
        manifest_hash="deadbeef",
        expires_at=2000.0,
        pid=123,
    )
    restored = LockInfo.from_dict(info.to_dict())
    assert restored == info


def test_acquire_overwrites_corrupt_lock_file(tmp_path: object) -> None:
    """Malformed lock JSON is replaced on acquire."""
    manifest = str(tmp_path / "manifest.yaml")
    pathlib.Path(manifest).write_text("family: test\n")
    lock_path = pathlib.Path(manifest + ".keeper-manifest-lock")
    lock_path.write_text("{ not valid json")
    lock = FileLock(manifest)
    lock.acquire()
    lock.release()
    assert lock_path.exists()
    assert lock_path.stat().st_size == 0


def test_expired_existing_lock_allows_acquire(tmp_path: object) -> None:
    """Stale lock file with past expires_at is overwritten."""
    manifest = str(tmp_path / "manifest.yaml")
    pathlib.Path(manifest).write_text("family: test\n")
    lock_path = pathlib.Path(manifest + ".keeper-manifest-lock")
    old = LockInfo(
        holder="other:999",
        acquired_at=time.time() - 1000.0,
        manifest_hash="x",
        expires_at=time.time() - 1.0,
    )
    lock_path.write_text(json.dumps(old.to_dict()))
    lock = FileLock(manifest)
    info = lock.acquire()
    assert "other:999" not in info.holder
    lock.release()
    assert lock_path.exists()
    assert lock_path.stat().st_size == 0


def test_dead_pid_lock_file_is_cleaned_up(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")
    lock_path = pathlib.Path(str(manifest) + ".keeper-manifest-lock")
    dead_pid = 42424242
    old = LockInfo(
        holder=f"other:{dead_pid}",
        acquired_at=time.time(),
        manifest_hash="x",
        expires_at=time.time() + 60.0,
        pid=dead_pid,
        pid_start_time="old-start",
    )
    lock_path.write_text(json.dumps(old.to_dict()), encoding="utf-8")
    monkeypatch.setattr(
        lock_module,
        "_pid_exists",
        lambda pid: False if pid == dead_pid else True,
    )

    lock = FileLock(str(manifest))
    info = lock.acquire()

    assert info.pid == os.getpid()
    assert f"other:{dead_pid}" not in info.holder
    lock.release()
    assert lock_path.exists()
    assert lock_path.stat().st_size == 0


def test_stale_pid_start_time_lock_file_is_cleaned_up(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")
    lock_path = pathlib.Path(str(manifest) + ".keeper-manifest-lock")
    pid = os.getpid()
    old = LockInfo(
        holder=f"other:{pid}",
        acquired_at=time.time(),
        manifest_hash="x",
        expires_at=time.time() + 60.0,
        pid=pid,
        pid_start_time="old-start",
    )
    lock_path.write_text(json.dumps(old.to_dict()), encoding="utf-8")
    monkeypatch.setattr(lock_module, "_process_start_stamp", lambda _: "new-start")

    lock = FileLock(str(manifest))
    info = lock.acquire()

    assert info.pid_start_time == "new-start"
    lock.release()
    assert lock_path.exists()
    assert lock_path.stat().st_size == 0


def test_live_pid_start_time_metadata_without_os_lock_is_rejected(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")
    lock_path = pathlib.Path(str(manifest) + ".keeper-manifest-lock")
    pid = os.getpid()
    live = LockInfo(
        holder=f"other:{pid}",
        acquired_at=time.time(),
        manifest_hash="x",
        expires_at=time.time() + 60.0,
        pid=pid,
        pid_start_time="same-start",
    )
    lock_path.write_text(json.dumps(live.to_dict()), encoding="utf-8")
    monkeypatch.setattr(lock_module, "_process_start_stamp", lambda _: "same-start")

    with pytest.raises(ApplyLockError, match=f"other:{pid}"):
        FileLock(str(manifest)).acquire()


def test_concurrent_acquisition_under_thread_load(tmp_path: pathlib.Path) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")
    worker_count = 16
    barrier = threading.Barrier(worker_count)
    release_event = threading.Event()
    results: list[bool] = []
    results_lock = threading.Lock()

    def contender() -> None:
        barrier.wait(timeout=5)
        lock = FileLock(str(manifest))
        try:
            lock.acquire()
        except ApplyLockError:
            with results_lock:
                results.append(False)
            return

        with results_lock:
            results.append(True)
        release_event.wait(timeout=5)
        lock.release()

    threads = [threading.Thread(target=contender) for _ in range(worker_count)]
    for thread in threads:
        thread.start()

    deadline = time.time() + 5
    while time.time() < deadline:
        with results_lock:
            if len(results) == worker_count:
                break
        time.sleep(0.01)
    release_event.set()
    for thread in threads:
        thread.join(timeout=5)

    assert results.count(True) == 1
    assert results.count(False) == worker_count - 1


def test_permission_error_opening_lock_becomes_apply_lock_error(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")
    lock_path = pathlib.Path(str(manifest) + ".keeper-manifest-lock")
    original_os_open = lock_module.os.open
    original_path_open = pathlib.Path.open

    def deny_os_open(path: object, flags: int, mode: int = 0o600, **kwargs: object) -> int:
        decoded = os.fsdecode(path)  # type: ignore[arg-type]
        if decoded == lock_path.name or pathlib.Path(decoded) == lock_path:
            raise PermissionError("denied")
        return original_os_open(path, flags, mode, **kwargs)  # type: ignore[arg-type]

    def deny_path_open(self: pathlib.Path, *args: object, **kwargs: object) -> object:
        if self == lock_path:
            raise PermissionError("denied")
        return original_path_open(self, *args, **kwargs)

    monkeypatch.setattr("keeper_manifest.core.boundaries.fs.os.open", deny_os_open)
    monkeypatch.setattr(pathlib.Path, "open", deny_path_open)
    if os.name == "nt":
        from keeper_manifest.core.boundaries import _win_ntfs

        orig_win_open = _win_ntfs.open_child_rw_fd

        def deny_win_open(parent_handle: int, name: str, **kwargs: object) -> int:
            if name == lock_path.name:
                raise PermissionError("denied")
            return orig_win_open(parent_handle, name, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(_win_ntfs, "open_child_rw_fd", deny_win_open)

    with pytest.raises(ApplyLockError, match="Could not open apply lock"):
        FileLock(str(manifest)).acquire()


def test_release_without_acquire_is_noop(tmp_path: pathlib.Path) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")

    FileLock(str(manifest)).release()


def test_release_swallows_cleanup_error_and_preserves_stable_inode(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")
    lock_path = pathlib.Path(str(manifest) + ".keeper-manifest-lock")
    lock = FileLock(str(manifest))
    lock.acquire()
    first_ino = lock_path.stat().st_ino

    def flaky_fsync(_fd: int) -> None:
        raise OSError("simulated fsync failure")

    monkeypatch.setattr(lock_module.os, "fsync", flaky_fsync)
    lock.release()
    monkeypatch.undo()

    assert lock_path.exists()
    assert lock_path.stat().st_size == 0
    second = FileLock(str(manifest))
    second.acquire()
    assert lock_path.stat().st_ino == first_ino
    second.release()


def test_lock_read_info_rejects_blank_and_non_object(tmp_path: pathlib.Path) -> None:
    lock_path = tmp_path / "lock"
    lock_path.write_bytes(b"   ")
    with lock_path.open("rb") as fh:
        assert lock_module._read_lock_info_from_handle(fh) is None

    lock_path.write_text("[]", encoding="utf-8")
    with lock_path.open("rb") as fh:
        assert lock_module._read_lock_info_from_handle(fh) is None


def test_lock_read_info_os_error_becomes_apply_lock_error(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "lock"
    lock_path.write_text("{}", encoding="utf-8")

    with lock_path.open("rb") as fh:
        orig_fstat = os.fstat
        target_fd = fh.fileno()

        def broken_fstat(fd: int) -> object:
            if fd == target_fd:
                raise OSError("fstat failed")
            return orig_fstat(fd)

        monkeypatch.setattr(lock_module.os, "fstat", broken_fstat)
        with pytest.raises(ApplyLockError, match="metadata"):
            lock_module._read_lock_info_from_handle(fh)


def test_process_start_stamp_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lock_module, "_pid_exists", lambda _pid: False)
    assert lock_module._process_start_stamp(12345) is None

    monkeypatch.setattr(lock_module, "_pid_exists", lambda _pid: True)
    monkeypatch.setattr(lock_module.sys, "platform", "linux")

    def fake_proc_stat(self: pathlib.Path, *args: object, **kwargs: object) -> str:
        if self.as_posix() == "/proc/12345/stat":
            return "12345 (python) " + " ".join(["S", *[str(i) for i in range(1, 21)]])
        raise OSError("missing")

    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.fs.read_text",
        lambda root, rel, **_kwargs: fake_proc_stat(root.path / rel),
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.fs.WorkspaceRoot",
        lambda path, **_kwargs: __import__("contextlib").nullcontext(
            type("_Root", (), {"path": pathlib.Path(path)})()
        ),
    )
    assert lock_module._process_start_stamp(12345) == "linux-starttime:19"

    def bad_proc_stat(self: pathlib.Path, *args: object, **kwargs: object) -> str:
        if self.as_posix() == "/proc/12345/stat":
            return "not a proc stat"
        raise OSError("missing")

    class Result:
        returncode = 0
        stdout = "Sun May 10 10:00:00 2026\n"

    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.fs.read_text",
        lambda root, rel, **_kwargs: bad_proc_stat(root.path / rel),
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
        lambda name, **_k: name,
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", lambda *_args, **_kwargs: Result()
    )
    # Hosts without ps (native Windows) must still exercise the simulated POSIX path.
    monkeypatch.setattr(lock_module.os.path, "isfile", lambda path: path == "/bin/ps")
    assert lock_module._process_start_stamp(12345).startswith("ps-lstart:")


def test_process_start_stamp_win32_uses_wmic_creationdate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    real_path_cls = pathlib.PosixPath if os.name == "posix" else pathlib.WindowsPath
    sys32_dir = tmp_path / "Windows" / "System32"
    wmic_path = sys32_dir / "wbem" / "WMIC.exe"
    wmic_path.parent.mkdir(parents=True)
    wmic_path.write_bytes(b"")

    called_argv: list[str] = []

    class Result:
        returncode = 0
        stdout = "CreationDate=20260510100000.000000+000\r\n"

    def fake_run(argv: list[str], *_args: object, **_kwargs: object) -> Result:
        called_argv.extend(argv)
        return Result()

    with monkeypatch.context() as mp:
        mp.setattr(lock_module, "_pid_exists", lambda _pid: True)
        mp.setattr(lock_module.sys, "platform", "win32")
        mp.setattr(lock_module.os, "name", "nt")
        # Spoofed SystemRoot must be ignored in favor of trusted_system_path_dirs().
        mp.setenv("SystemRoot", str(tmp_path / "DecoyWindows"))
        mp.setattr(lock_module, "trusted_system_path_dirs", lambda: (str(sys32_dir),))
        mp.setattr(lock_module, "Path", real_path_cls)
        mp.setattr(
            "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
            lambda name, **_k: name,
        )
        mp.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", fake_run)
        stamp = lock_module._process_start_stamp(12345)

    assert stamp == "wmic-creationdate:20260510100000.000000+000"
    assert called_argv[0] == str(wmic_path)


def test_lock_file_read_accepts_at_byte_cap(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = str(tmp_path / "manifest.yaml")
    pathlib.Path(manifest).write_text("family: test\n")
    lock_path = pathlib.Path(manifest + ".keeper-manifest-lock")
    old = LockInfo(
        holder="other:999",
        acquired_at=time.time(),
        manifest_hash="x",
        expires_at=time.time() + 60.0,
    )
    raw = json.dumps(old.to_dict())
    lock_path.write_text(raw, encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_LOCK_MAX_BYTES", str(len(raw.encode("utf-8"))))
    # Pin _pid_exists -> True so the held lock is treated as live regardless of
    # whether PID 999 happens to exist on the host (e.g. macOS vs Linux runner).
    monkeypatch.setattr(lock_module, "_pid_exists", lambda _pid: True)

    with pytest.raises(ApplyLockError, match="other:999"):
        FileLock(manifest).acquire()


def test_lock_file_read_rejects_just_over_byte_cap(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = str(tmp_path / "manifest.yaml")
    pathlib.Path(manifest).write_text("family: test\n")
    lock_path = pathlib.Path(manifest + ".keeper-manifest-lock")
    old = LockInfo(
        holder="other:999",
        acquired_at=time.time(),
        manifest_hash="x",
        expires_at=time.time() + 60.0,
    )
    raw = json.dumps(old.to_dict())
    lock_path.write_text(raw, encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_LOCK_MAX_BYTES", str(len(raw.encode("utf-8")) - 1))
    # Pin _pid_exists -> True so the test exercises the byte-cap rejection path,
    # not the stale-PID cleanup path (host-dependent).
    monkeypatch.setattr(lock_module, "_pid_exists", lambda _pid: True)

    lock = FileLock(manifest)
    info = lock.acquire()

    assert "other:999" not in info.holder
    lock.release()


def test_lock_manifest_hash_accepts_at_byte_cap(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_LOCK_MAX_MANIFEST_BYTES", str(manifest.stat().st_size))

    assert _manifest_hash(str(manifest)) != "unknown"


def test_lock_manifest_hash_rejects_just_over_byte_cap(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_LOCK_MAX_MANIFEST_BYTES", str(manifest.stat().st_size - 1))

    assert _manifest_hash(str(manifest)) == "unknown"


def test_lock_rejects_preplanted_symlink_without_truncating_target(
    tmp_path: pathlib.Path,
) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")
    canary = tmp_path / "canary.txt"
    canary_bytes = b"CRITICAL_USER_DATA_MUST_NOT_BE_TRUNCATED\n"
    canary.write_bytes(canary_bytes)

    lock_path = pathlib.Path(str(manifest) + ".keeper-manifest-lock")
    lock_path.symlink_to(canary)

    assert lock_module._read_lock_info_from_path(lock_path) is None
    with pytest.raises(ApplyLockError):
        FileLock(str(manifest)).acquire()

    assert canary.read_bytes() == canary_bytes


@pytest.mark.skipif(os.name == "nt", reason="POSIX hardlink st_nlink semantics")
def test_lock_rejects_preplanted_hardlink_without_truncating_target(
    tmp_path: pathlib.Path,
) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")
    canary = tmp_path / "canary.txt"
    canary_bytes = b"HARDLINK_CANARY_MUST_STAY_INTACT\n"
    canary.write_bytes(canary_bytes)

    lock_path = pathlib.Path(str(manifest) + ".keeper-manifest-lock")
    os.link(canary, lock_path)
    assert lock_path.stat().st_nlink == 2

    assert lock_module._read_lock_info_from_path(lock_path) is None
    with pytest.raises(ApplyLockError):
        FileLock(str(manifest)).acquire()

    assert canary.read_bytes() == canary_bytes


@pytest.mark.skipif(os.name == "nt", reason="POSIX file permission bits")
def test_lock_enforces_0600_mode_on_posix(tmp_path: pathlib.Path) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")
    lock_path = pathlib.Path(str(manifest) + ".keeper-manifest-lock")
    lock_path.write_text("", encoding="utf-8")
    os.chmod(lock_path, 0o700)

    with FileLock(str(manifest)):
        assert stat.S_IMODE(lock_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(lock_path.stat().st_mode) == 0o600


def test_lock_waiters_contend_on_single_stable_inode(tmp_path: pathlib.Path) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")
    lock_path = pathlib.Path(str(manifest) + ".keeper-manifest-lock")

    inodes: list[int] = []
    for _ in range(4):
        with FileLock(str(manifest)):
            st = os.lstat(lock_path)
            assert stat.S_ISREG(st.st_mode)
            inodes.append(st.st_ino)
        assert lock_path.exists()
        assert lock_path.stat().st_size == 0

    assert len(set(inodes)) == 1

    active_holders = 0
    max_simultaneous_holders = 0
    guard = threading.Lock()
    observed_inodes: list[int] = []

    def worker() -> None:
        nonlocal active_holders, max_simultaneous_holders
        for _ in range(5):
            lock = FileLock(str(manifest))
            try:
                lock.acquire()
            except ApplyLockError:
                continue
            try:
                with guard:
                    active_holders += 1
                    max_simultaneous_holders = max(max_simultaneous_holders, active_holders)
                    observed_inodes.append(os.lstat(lock_path).st_ino)
                time.sleep(0.005)
            finally:
                with guard:
                    active_holders -= 1
                lock.release()

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert max_simultaneous_holders == 1
    assert set(observed_inodes) == {inodes[0]}


@pytest.mark.skipif(os.name == "nt", reason="Windows prevents unlinking an open locked file")
def test_lock_detects_external_replace_after_flock(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("family: test\n", encoding="utf-8")
    lock_path = pathlib.Path(str(manifest) + ".keeper-manifest-lock")
    real_try_lock = lock_module._try_lock_handle

    def replace_on_lock(fh: object) -> bool:
        locked = real_try_lock(fh)  # type: ignore[arg-type]
        lock_path.unlink()
        lock_path.write_text("{}", encoding="utf-8")
        return locked

    monkeypatch.setattr(lock_module, "_try_lock_handle", replace_on_lock)
    with pytest.raises(ApplyLockError):
        FileLock(str(manifest)).acquire()


def _p3a_write_source(tmp_path, kind="vault"):
    path = tmp_path / f"{kind}.yaml"
    if kind == "envelope":
        from tests.test_apply_envelope import _write_envelope

        _write_envelope(path)
    elif kind == "spec":
        path.write_text(
            "schema: keeper-manifest-spec.v1\nname: p3a\nspecs:\n  - uid_ref: db\n    title: Database\n    manifest_yaml: 'schema: keeper-vault.v1'\n"
        )
    else:
        path.write_text(
            "schema: keeper-vault.v1\nrecords:\n  - uid_ref: db\n    type: login\n    title: Database\n"
        )
    return path


@pytest.mark.parametrize("drift", [False, True])
def test_p3a_public_spec_route_persists_before_native_write_and_checks_fresh_content(
    tmp_path, monkeypatch, drift
):
    from keepercommander import api as native_api
    from keepercommander.params import KeeperParams, RecordOwner
    from keepercommander.subfolder import UserFolderNode

    from keeper_manifest import api
    from keeper_manifest.providers import keeper_manifest_spec_provider as spec
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    source = _p3a_write_source(tmp_path, "spec")
    state_path = pathlib.Path(str(source) + ".keeper-manifest-state")
    journal_path = pathlib.Path(str(source) + ".keeper-manifest-journal")
    params = KeeperParams()
    params.user = "synthetic-spec-operator"
    params.account_uid = "synthetic-spec-account"
    params.session_token = "synthetic-spec-session"
    folder = UserFolderNode()
    folder.uid = "FOLDER"
    folder.name = "Spec storage"
    params.folder_cache[folder.uid] = folder
    params.subfolder_record_cache = {"FOLDER": []}
    uid = "SYNTHETIC_SPEC_UID"
    effects, readbacks = [], []

    class Add:
        def execute(self, active, **kwargs):
            assert active is params and kwargs["folder"] == "FOLDER"
            data = json.loads(journal_path.read_bytes())
            assert data["source"]["canonical_path"] == str(source.resolve())
            assert data["events"][-1]["phase"] == "intent"
            assert not state_path.exists()
            with pytest.raises(ApplyLockError):
                FileLock(str(source)).acquire()
            record = json.loads(kwargs["data"])
            if drift:
                next(f for f in record["custom"] if f["label"] == "manifest_yaml")["value"] = [
                    "drifted"
                ]
            params.record_cache[uid] = {"version": 3, "data_unencrypted": json.dumps(record)}
            params.subfolder_record_cache["FOLDER"].append(uid)
            effects.append(uid)
            return uid

    def fresh_sync(active):
        assert active is params
        if effects:
            phase = json.loads(journal_path.read_bytes())["events"][-1]["phase"]
            # Backend execute_verified_write refreshes while the journal row is
            # still in "intent"; the outer journal observer refreshes after "returned".
            assert phase in {"intent", "returned"}
            # Simulate authoritative server ownership metadata arriving at sync,
            # independently of the editable marker written by RecordAdd.
            active.record_owner_cache[uid] = RecordOwner(True, params.account_uid)
            readbacks.append((uid, phase))

    import click

    monkeypatch.setenv("KEEPER_MANIFEST_STATE_DIR", str(tmp_path / "operator-state"))
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda name, **_kw: name,
    )
    monkeypatch.setattr(CommanderCliProvider, "_get_keeper_params", lambda self: params)
    monkeypatch.setattr(spec, "record_add_command_class", lambda: Add)
    monkeypatch.setattr(native_api, "sync_down", fresh_sync)
    monkeypatch.setattr(click, "confirm", lambda *a, **kw: True)
    result = api.apply(
        source,
        provider="commander",
        folder_uid="FOLDER",
        auto_approve=False,
    )
    from keeper_manifest.core.redact import redact

    assert effects == [uid], (
        f"api.apply did not execute native write (exit_code={result.exit_code}): "
        f"{redact(result.stderr)[:500]}"
    )
    data = json.loads(journal_path.read_bytes())
    if drift:
        assert readbacks == [(uid, "intent")]
        assert result.exit_code != 0
        assert data["events"][-1]["phase"] == "uncertain"
        assert not state_path.exists()
    else:
        assert readbacks == [(uid, "intent"), (uid, "returned")]
        assert result.exit_code == 0, result.stderr
        assert [e["phase"] for e in data["events"]] == ["intent", "returned", "verified"]
        assert data["runs"][-1]["status"] == "complete"
        entries = json.loads(state_path.read_bytes())["entries"]
        assert any(
            e["namespace"] == "keeper-manifest-spec:specs"
            and e["uid_ref"] == "db"
            and e["keeper_uid"] == uid
            for e in entries
        )


def _p3a_invoke(route, source, *, includes=(), dry_run=False):
    import importlib

    from click.testing import CliRunner

    if route == "cli":
        main = importlib.import_module("keeper_manifest.cli.main").main
        argv = ["--provider", "mock", "apply", str(source), "--auto-approve"]
        if dry_run:
            argv.append("--dry-run")
        if includes:
            # CLI includes replace, rather than append to, the positional source.
            argv = ["--provider", "mock", "apply", "--auto-approve"]
            for path in (source, *includes):
                argv.extend(["--include", str(path)])
        return CliRunner().invoke(main, argv)
    from keeper_manifest import api, shim

    return (api if route == "api" else shim).apply(
        source, provider="mock", auto_approve=True, dry_run=dry_run, include_paths=includes
    )


@pytest.mark.parametrize("route", ["cli", "shim", "api"])
@pytest.mark.parametrize("kind", ["vault", "envelope", "spec"])
def test_p3a_apply_routes_share_canonical_lock(tmp_path, monkeypatch, route, kind):
    import importlib

    source = _p3a_write_source(tmp_path, kind)
    cli = importlib.import_module("keeper_manifest.cli.main")
    plans, mutations = [], []
    build = cli._build_plan

    def plan(*args, **kwargs):
        plans.append(True)
        return build(*args, **kwargs)

    monkeypatch.setattr(cli, "_build_plan", plan)
    monkeypatch.setattr(cli, "_dispatch_apply_plan", lambda *a, **k: mutations.append(True) or [])
    # A second handle in the same process exercises the real OS advisory lock.
    with FileLock(str(source)):
        result = _p3a_invoke(route, source)
    assert not plans, "KM16 fresh planning ran outside canonical source lock"
    assert not mutations, "KM16 public apply bypassed the held source lock"
    assert result.exit_code != 0
    text = getattr(result, "output", "") or getattr(result, "stderr", "")
    assert "lock" in text.lower() or "held" in text.lower(), text


@pytest.mark.parametrize("route", ["cli", "shim", "api"])
def test_p3a_include_and_credential_temp_use_original_anchor(tmp_path, monkeypatch, route):
    import importlib

    source = _p3a_write_source(tmp_path)
    overlay = tmp_path / "overlay.yaml"
    overlay.write_text("schema: keeper-vault.v1\nrecords: []\n")
    cli = importlib.import_module("keeper_manifest.cli.main")
    consumed = []
    resolve = cli._resolve_credential_refs_in_memory

    def credential_copy(path):
        consumed.append(path)
        return resolve(path)

    monkeypatch.setattr(cli, "_resolve_credential_refs_in_memory", credential_copy)
    with FileLock(str(source.resolve())):
        result = _p3a_invoke(route, source, includes=(overlay,))
    assert result.exit_code != 0
    assert not consumed, "KM16 include/temp route resolved write input before original-source lock"
    assert not list(tmp_path.glob("overlay.yaml.keeper-manifest-*"))


def test_p3a_source_capture_bound_to_consumed_bytes(tmp_path, monkeypatch):
    import hashlib
    import importlib

    source = _p3a_write_source(tmp_path)
    cli = importlib.import_module("keeper_manifest.cli.main")
    build = cli._build_plan
    captured = source.read_bytes()
    seen = []

    def planning(ctx, path, **kwargs):
        session = ctx.obj.get("_apply_run_session")
        assert session is not None, "KM16 captured-source run session absent during real planning"
        seen.append(session)
        # A pathname reread after this boundary must not be misreported as the
        # bytes consumed by the already captured plan.
        source.write_text(source.read_text().replace("Database", "Changed on disk"))
        plan = build(ctx, path, **kwargs)
        journal = json.loads(pathlib.Path(str(source) + ".keeper-manifest-journal").read_bytes())
        assert journal["source"]["inputs"][0]["sha256"] == hashlib.sha256(captured).hexdigest()
        assert plan.changes[0].title == "Database"
        raise RuntimeError("stop after captured-plan check")

    monkeypatch.setattr(cli, "_build_plan", planning)
    result = _p3a_invoke("cli", source)
    assert seen, str(result.exception)
    assert isinstance(result.exception, RuntimeError)
    with FileLock(str(source)):
        pass


@pytest.mark.parametrize("failure", ["exception", "system-exit"])
def test_p3a_lock_precedes_plan_reconcile_and_releases(tmp_path, monkeypatch, failure):
    import importlib

    source = _p3a_write_source(tmp_path)
    cli = importlib.import_module("keeper_manifest.cli.main")
    observed = []

    def planning(*args, **kwargs):
        probe = FileLock(str(source))
        try:
            probe.acquire()
        except ApplyLockError:
            observed.append("locked")
        else:
            probe.release()
            observed.append("unlocked")
        if failure == "exception":
            raise RuntimeError("synthetic planning failure")
        raise SystemExit(7)

    monkeypatch.setattr(cli, "_build_plan", planning)
    result = _p3a_invoke("cli", source)
    assert observed == ["locked"], "KM16 lock must precede fresh plan/reconciliation"
    assert result.exit_code != 0
    with FileLock(str(source)):
        pass
    assert pathlib.Path(str(source) + ".keeper-manifest-lock").stat().st_size == 0


@pytest.mark.parametrize("route", ["cli", "shim", "api"])
def test_p3a_dryrun_has_no_mutation_state(tmp_path, route):
    source = _p3a_write_source(tmp_path)
    result = _p3a_invoke(route, source, dry_run=True)
    assert result.exit_code == 2
    assert list(tmp_path.iterdir()) == [source]


def test_p3a_spec_joins_single_lock_without_reentrancy(tmp_path, monkeypatch):

    source = _p3a_write_source(tmp_path, "spec")
    acquired = []
    original = FileLock.acquire

    def acquire(self):
        acquired.append(True)
        return original(self)

    monkeypatch.setattr(FileLock, "acquire", acquire)
    result = _p3a_invoke("cli", source)
    assert result.exit_code == 0, result.output
    assert len(acquired) == 1, "KM16 spec must join exactly one top-level source lock"


def test_p3a_different_sources_are_honestly_independent(tmp_path):
    one, two = tmp_path / "one.yaml", tmp_path / "two.yaml"
    one.write_text("synthetic\n")
    two.write_text("synthetic\n")
    with FileLock(str(one)), FileLock(str(two)):
        assert (
            pathlib.Path(str(one) + ".keeper-manifest-lock").stat().st_ino
            != pathlib.Path(str(two) + ".keeper-manifest-lock").stat().st_ino
        )


def test_p3a_symlink_alias_contends_on_original_source(tmp_path):
    source = _p3a_write_source(tmp_path)
    alias = tmp_path / "alias.yaml"
    alias.symlink_to(source)
    with FileLock(str(source.resolve())):
        result = _p3a_invoke("cli", alias)
    assert result.exit_code != 0, "KM16 source alias bypassed canonical lock"
    assert not pathlib.Path(str(alias) + ".keeper-manifest-lock").exists()


def test_p3a_include_identity_preserves_order_duplicates_and_consumed_hashes(tmp_path, monkeypatch):
    import hashlib
    import importlib

    source = _p3a_write_source(tmp_path)
    overlay = tmp_path / "overlay.yaml"
    overlay.write_text("schema: keeper-vault.v1\nrecords: []\n")
    expected = [source, overlay, overlay]
    cli = importlib.import_module("keeper_manifest.cli.main")
    observed = []

    def build(ctx, path, **kwargs):
        journal = pathlib.Path(str(source) + ".keeper-manifest-journal")
        assert journal.exists(), "KM16 no canonical include-set journal before plan"
        data = json.loads(journal.read_bytes())
        assert data["source"]["inputs"] == [
            {"path": str(p.resolve()), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in expected
        ]
        assert len(data["source"]["digest"]) == 64
        observed.append(True)
        raise RuntimeError("synthetic stop after source capture")

    monkeypatch.setattr(cli, "_build_plan", build)
    _p3a_invoke("cli", source, includes=(overlay, overlay))
    assert observed == [True], "KM16 include identity was not available to fresh planning"


def test_p3a_credential_temp_preserves_original_session_anchor(tmp_path, monkeypatch):
    import importlib

    from keeper_manifest import api
    from tests.test_checkpoint import _p3a_assert_intent
    from tests.test_shim_library import _p3a_public_service_target

    source, supplied, provider, client = _p3a_public_service_target(tmp_path, monkeypatch)
    temporary = tmp_path / "synthetic-resolved.yaml"
    cli = importlib.import_module("keeper_manifest.cli.main")

    def resolve(path):
        return cli.read_manifest_document(path)

    original = client._post_async

    def post(command, filedata=None):
        if command.startswith("record-add"):
            _p3a_assert_intent(source, "res.new")
            assert not temporary.exists()
            assert not pathlib.Path(str(temporary) + ".keeper-manifest-lock").exists()
            assert not pathlib.Path(str(temporary) + ".keeper-manifest-journal").exists()
        return original(command, filedata)

    monkeypatch.setattr(cli, "_resolve_credential_refs_in_memory", resolve)
    monkeypatch.setattr(client, "_post_async", post)
    from keeper_manifest.core.planner import ContextIdentity, PreparedPlan

    result = api.apply(
        PreparedPlan.from_plan(
            supplied, context=ContextIdentity(provider="service", folder_uid="FOLDER")
        ),
        manifest_path=source,
        provider="service",
        folder_uid="FOLDER",
        auto_approve=True,
    )
    assert result.exit_code == 0, result.stderr


def _p3a_ag_invoke(route, source, *, state_from=None, includes=(), dry_run=False):
    import importlib

    from click.testing import CliRunner

    from keeper_manifest import api, shim

    cli = importlib.import_module("keeper_manifest.cli.main")
    if route == "cli":
        args = ["--provider", "mock", "apply"]
        if includes:
            for path in (source, *includes):
                args.extend(["--include", str(path)])
        else:
            args.append(str(source))
        if state_from:
            args.extend(["--state-from", str(state_from)])
        if dry_run:
            args.append("--dry-run")
        return CliRunner().invoke(cli.main, [*args, "--auto-approve"])
    return (api if route == "api" else shim).apply(
        source,
        provider="mock",
        state_from=state_from,
        include_paths=includes,
        auto_approve=True,
        dry_run=dry_run,
    )


@pytest.mark.parametrize("route", ["cli", "api", "shim"])
@pytest.mark.parametrize("correct_unlock", [True, False])
def test_p3a_ag01_unlock_preserves_capture(tmp_path, monkeypatch, route, correct_unlock):
    import importlib

    cli = importlib.import_module("keeper_manifest.cli.main")
    source, before = tmp_path / "source.yaml", tmp_path / "state.yaml"
    before.write_text(
        "schema: keeper-vault.v1\nrecords:\n  - uid_ref: db\n    type: login\n    title: Old\n"
    )
    source.write_text(
        "schema: keeper-vault.v1\nlock:\n  mode: enforce\n  unlock: env_flag\nrecords:\n  - uid_ref: db\n    type: login\n    title: Captured\n"
    )
    monkeypatch.setenv(
        "KEEPER_MANIFEST_UNLOCK",
        str(source.resolve()) if correct_unlock else str(tmp_path / "wrong.yaml"),
    )
    original, dispatched, captures = cli._build_plan, [], []

    def build(ctx, path, **kwargs):
        if ctx.obj.get("_apply_run_session") is not None:
            source.write_text(source.read_text().replace("Captured", "Raced"))
        plan = original(ctx, path, **kwargs)
        captures.extend(c.title for c in plan.changes)
        return plan

    dispatch = cli._dispatch_apply_plan

    def apply(*args, **kwargs):
        dispatched.append(True)
        return dispatch(*args, **kwargs)

    monkeypatch.setattr(cli, "_build_plan", build)
    monkeypatch.setattr(cli, "_dispatch_apply_plan", apply)
    result = _p3a_ag_invoke(route, source, state_from=before)
    if correct_unlock:
        assert result.exit_code == 0, result.stderr
        assert dispatched and "Captured" in captures and "Raced" not in captures
    else:
        assert result.exit_code != 0 and not dispatched


@pytest.mark.parametrize("route", ["cli", "api", "shim"])
def test_p3a_ag02_lock_precedes_include_capture(tmp_path, monkeypatch, route):
    import tempfile

    source, overlay = tmp_path / "source.yaml", tmp_path / "overlay.yaml"
    source.write_text(
        "schema: keeper-vault.v1\nrecords:\n  - uid_ref: db\n    type: login\n    title: Database\n"
    )
    overlay.write_text("schema: keeper-vault.v1\nrecords: []\n")
    native, materialized = tempfile.mkstemp, []

    def spy(*args, **kwargs):
        if kwargs.get("prefix") == ".km-merged-":
            materialized.append(True)
        return native(*args, **kwargs)

    monkeypatch.setattr(tempfile, "mkstemp", spy)
    with FileLock(str(source.resolve())):
        result = _p3a_ag_invoke(route, source, includes=(overlay, overlay))
    assert result.exit_code != 0
    assert materialized == [], "includes materialized before original-source lock"


@pytest.mark.parametrize("route", ["cli", "api", "shim"])
def test_p3a_ag02_ordered_duplicate_includes_control(tmp_path, route):
    source, overlay = tmp_path / "source.yaml", tmp_path / "overlay.yaml"
    source.write_text("schema: keeper-vault.v1\nrecords: []\n")
    overlay.write_text("schema: keeper-vault.v1\nrecords: []\n")
    result = _p3a_ag_invoke(route, source, includes=(overlay, overlay))
    assert result.exit_code == 0, result.stderr
    journal = json.loads(pathlib.Path(str(source) + ".keeper-manifest-journal").read_text())
    assert [row["path"] for row in journal["source"]["inputs"]] == [
        str(source),
        str(overlay),
        str(overlay),
    ]
    dry = _p3a_ag_invoke(route, source, includes=(overlay, overlay), dry_run=True)
    assert dry.exit_code == 0, dry.stderr


@pytest.mark.parametrize(
    "suffix,refs",
    [(".json", True), (".JSON", True), (".yaml", True), (".json", False), (".JSON", False)],
)
def test_p3a_sec_r4_07_typed_credentials_parse_and_public_apply(
    tmp_path, monkeypatch, suffix, refs
):
    import importlib

    import yaml

    from keeper_manifest import api
    from keeper_manifest.core.manifest import read_manifest_document

    cli = importlib.import_module("keeper_manifest.cli.main")
    source = tmp_path / ("manifest" + suffix)
    row = {
        "uid_ref": "login.one",
        "title": "Synthetic login",
        "type": "login",
        "fields": [{"type": "login", "value": ["offline"]}],
    }
    if refs:
        row["fields"].append({"type": "password", "value_env_ref": "P3A_SEC_R4_VALUE"})
    raw = {"schema": "keeper-vault.v1", "records": [row]}
    source.write_text(json.dumps(raw) if suffix.lower() == ".json" else yaml.safe_dump(raw))
    original = source.read_bytes()
    monkeypatch.setenv("P3A_SEC_R4_VALUE", "synthetic-sec-r4-only")
    assert cli.load_declarative_manifest(source) is not None
    resolved = cli._resolve_credential_refs_in_memory(source)
    parse_error = None
    try:
        if refs:
            assert resolved is not None
            assert not list(tmp_path.glob(".km-resolved-*"))
        else:
            assert resolved is None
        try:
            parsed = (
                cli.load_declarative_manifest_document(resolved)
                if resolved is not None
                else read_manifest_document(source)
            )
        except Exception as exc:
            parsed, parse_error = None, type(exc).__name__
        result = api.apply(source, provider="mock", auto_approve=True)
        assert source.read_bytes() == original
        assert "synthetic-sec-r4-only" not in result.stdout + result.stderr
        assert result.exit_code == 0 and parsed is not None, (
            "P3A-SEC-07: valid typed credential route changed serialization grammar; "
            f"suffix={suffix}, refs={refs}, parse_error={parse_error}, exit={result.exit_code}"
        )
    finally:
        pass


def test_pid_exists_on_windows_uses_openprocess_not_os_kill(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ctypes
    from types import SimpleNamespace

    closed: list[int] = []

    class FakeKernel32:
        def __init__(self, *, handle: int, exit_code: int, last_error: int = 0) -> None:
            self._handle = handle
            self._exit_code = exit_code
            self._last_error = last_error

        def OpenProcess(self, _access: int, _inherit: bool, _pid: int) -> int:
            return self._handle

        def GetLastError(self) -> int:
            return self._last_error

        def GetExitCodeProcess(self, _handle: int, out: object) -> int:
            out._obj.value = self._exit_code  # type: ignore[attr-defined]
            return 1

        def CloseHandle(self, handle: int) -> None:
            closed.append(handle)

    with monkeypatch.context() as mp:
        mp.setattr(lock_module.os, "name", "nt")
        mp.setattr(
            lock_module.os,
            "kill",
            lambda *_args: (_ for _ in ()).throw(AssertionError("os.kill must not run on Windows")),
        )

        mp.setattr(
            ctypes,
            "windll",
            SimpleNamespace(kernel32=FakeKernel32(handle=42, exit_code=259)),
            raising=False,
        )
        assert lock_module._pid_exists(1234) is True
        assert closed == [42]

        mp.setattr(
            ctypes,
            "windll",
            SimpleNamespace(kernel32=FakeKernel32(handle=43, exit_code=0)),
            raising=False,
        )
        assert lock_module._pid_exists(1234) is False

        mp.setattr(
            ctypes,
            "windll",
            SimpleNamespace(kernel32=FakeKernel32(handle=0, exit_code=0, last_error=5)),
            raising=False,
        )
        assert lock_module._pid_exists(1234) is True


def test_file_lock_in_root_stays_anchored_across_directory_swap(
    tmp_path: pathlib.Path,
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX dir_fd rename semantics")
    from keeper_manifest.core.boundaries import fs as km_fs

    orig = tmp_path / "orig"
    moved = tmp_path / "orig-moved"
    decoy = tmp_path / "decoy"
    orig.mkdir()
    decoy.mkdir()
    (orig / "manifest.yaml").write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
    (decoy / "manifest.yaml").write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")

    with km_fs.WorkspaceRoot(orig) as ws_root:
        os.rename(orig, moved)
        os.rename(decoy, orig)

        with FileLock.in_root(ws_root, "manifest.yaml") as info:
            assert info.pid == os.getpid()
            assert (moved / "manifest.yaml.keeper-manifest-lock").exists()
            assert not (orig / "manifest.yaml.keeper-manifest-lock").exists()
            # Concurrent acquire on the same pinned directory inode must fail
            with pytest.raises(ApplyLockError, match="held"):
                FileLock.in_root(ws_root, "manifest.yaml").acquire()
            # A separate lock targeting the decoy directory path does not collide
            with FileLock(str(orig / "manifest.yaml")) as decoy_info:
                assert decoy_info.pid == os.getpid()

        assert (moved / "manifest.yaml.keeper-manifest-lock").stat().st_size == 0
        # Decoy was only touched by the explicit decoy lock above, not the pinned lock.
        # Verify re-acquiring a fresh pinned lock rejects unsafe manifest names.
        for bad_name in ("", " ", "sub/manifest.yaml", "../manifest.yaml", "..", "."):
            with pytest.raises(ValueError):
                FileLock.in_root(ws_root, bad_name)


def test_file_lock_in_root_decoy_untouched_when_only_pinned_lock_runs(
    tmp_path: pathlib.Path,
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX dir_fd rename semantics")
    from keeper_manifest.core.boundaries import fs as km_fs

    orig = tmp_path / "orig"
    moved = tmp_path / "orig-moved"
    decoy = tmp_path / "decoy"
    orig.mkdir()
    decoy.mkdir()
    (orig / "manifest.yaml").write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
    (decoy / "manifest.yaml").write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")

    with km_fs.WorkspaceRoot(orig) as ws_root:
        os.rename(orig, moved)
        os.rename(decoy, orig)
        with FileLock.in_root(ws_root, "manifest.yaml"):
            assert (moved / "manifest.yaml.keeper-manifest-lock").exists()
            assert not (orig / "manifest.yaml.keeper-manifest-lock").exists()
        assert not (orig / "manifest.yaml.keeper-manifest-lock").exists()
        assert list(orig.iterdir()) == [orig / "manifest.yaml"]
