"""Single-host apply lock for Keeper Manifest manifests.

Prevents concurrent ``keeper-manifest apply`` runs against the same manifest from
conflicting. The lock is an OS-backed advisory file lock plus JSON metadata
that records the holder PID and process start stamp for stale-file cleanup.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO

from keeper_manifest.core.path_guard import is_symlink_or_junction, is_windows_unsafe_path_name
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    positive_int_env,
    read_bytes_limited,
)
from keeper_manifest.core.safe_subprocess import resolve_executable, trusted_system_path_dirs

if TYPE_CHECKING:
    from keeper_manifest.core.boundaries.fs import TypedRoot, WorkspaceRoot

_LOCK_TIMEOUT_SECONDS = 300  # 5 minutes default
_LOCK_POLL_INTERVAL = 5
_DEFAULT_LOCK_MAX_BYTES = 64 * 1024
_DEFAULT_LOCK_MAX_DEPTH = 16
_DEFAULT_LOCK_MANIFEST_MAX_BYTES = 20 * 1024 * 1024
_PROCESS_START_TIMEOUT_SECONDS = 2

_HELD_LOCKS_GUARD = threading.Lock()
_HELD_LOCKS: set[Path | tuple[int, int, str]] = set()


def _lock_max_bytes() -> int:
    return positive_int_env("KEEPER_MANIFEST_LOCK_MAX_BYTES", _DEFAULT_LOCK_MAX_BYTES)


def _lock_max_depth() -> int:
    return positive_int_env("KEEPER_MANIFEST_LOCK_MAX_DEPTH", _DEFAULT_LOCK_MAX_DEPTH)


def _lock_manifest_max_bytes() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_LOCK_MAX_MANIFEST_BYTES", _DEFAULT_LOCK_MANIFEST_MAX_BYTES
    )


@dataclass
class LockInfo:
    holder: str  # hostname:pid
    acquired_at: float
    manifest_hash: str
    expires_at: float
    pid: int | None = None
    pid_start_time: str | None = None

    @property
    def is_expired(self) -> bool:
        return time.time() > self.expires_at

    def to_dict(self) -> dict[str, str]:
        payload = {
            "holder": self.holder,
            "acquired_at": str(self.acquired_at),
            "manifest_hash": self.manifest_hash,
            "expires_at": str(self.expires_at),
        }
        if self.pid is not None:
            payload["pid"] = str(self.pid)
        if self.pid_start_time:
            payload["pid_start_time"] = self.pid_start_time
        return payload

    @classmethod
    def from_dict(cls, d: dict[str, str]) -> LockInfo:
        return cls(
            holder=d["holder"],
            acquired_at=float(d["acquired_at"]),
            manifest_hash=d["manifest_hash"],
            expires_at=float(d["expires_at"]),
            pid=_parse_pid(d.get("pid")) or _pid_from_holder(d["holder"]),
            pid_start_time=d.get("pid_start_time") or None,
        )


class ApplyLockError(Exception):
    """Raised when the apply lock cannot be acquired."""


class FileLock:
    """
    File-based apply lock for single-host use.
    Uses a .keeper-manifest-lock file alongside the manifest.
    """

    def __init__(
        self, manifest_path: str | os.PathLike[str], timeout_seconds: int = _LOCK_TIMEOUT_SECONDS
    ) -> None:
        manifest_path_str = os.fspath(manifest_path)
        self._lock_path = manifest_path_str + ".keeper-manifest-lock"
        self._timeout = timeout_seconds
        self._manifest_hash = _manifest_hash(manifest_path_str)
        self._fh: BinaryIO | None = None
        self._lock_key: Path | tuple[int, int, str] | None = None
        self._pinned_root: TypedRoot | None = None
        self._lock_name: str | None = None

    @classmethod
    def in_root(
        cls,
        root: WorkspaceRoot,
        manifest_filename: str,
        timeout_seconds: int = _LOCK_TIMEOUT_SECONDS,
    ) -> FileLock:
        """Create a lock anchored to a cloned ``dir_fd`` inside *root*."""
        from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

        checked_root = km_fs._require_root(root)
        safe_name = _validate_manifest_filename(manifest_filename)
        lock_name = safe_name + ".keeper-manifest-lock"
        pinned = checked_root.clone_pinned()
        try:
            manifest_hash = _manifest_hash_in_root(pinned, safe_name)
            display = pinned.display_path(lock_name)
        except BaseException:
            pinned.close()
            raise
        instance = cls.__new__(cls)
        instance._lock_path = display
        instance._timeout = timeout_seconds
        instance._manifest_hash = manifest_hash
        instance._fh = None
        instance._lock_key = None
        instance._pinned_root = pinned
        instance._lock_name = lock_name
        return instance

    def _close_pinned_root(self) -> None:
        pinned = self._pinned_root
        if pinned is not None:
            self._pinned_root = None
            pinned.close()

    def close(self) -> None:
        """Release any held file lock and close any owned pinned directory handle."""
        try:
            self.release()
        finally:
            self._close_pinned_root()

    def acquire(self) -> LockInfo:
        """Acquire the lock. Raises ApplyLockError if already held."""
        pinned_root = self._pinned_root
        lock_name = self._lock_name
        lock_path = Path(self._lock_path)
        lock_key: Path | tuple[int, int, str] | None = None
        fh: BinaryIO | None = None
        locked = False
        try:
            if pinned_root is not None and lock_name is not None:
                dir_st = pinned_root.root_stat()
                lock_key = (dir_st.st_dev, dir_st.st_ino, lock_name)
            else:
                lock_key = _lock_key(lock_path)
            _reserve_process_lock(lock_key, self._lock_path)

            if pinned_root is not None and lock_name is not None:
                fh = _open_lock_file_rw_in_root(pinned_root, lock_name, self._lock_path)
            else:
                fh = _open_lock_file_rw(lock_path, self._lock_path)

            if not _try_lock_handle(fh):
                raise ApplyLockError(
                    _lock_held_message(
                        self._lock_path,
                        lock_path,
                        pinned_root=pinned_root,
                        lock_name=lock_name,
                    )
                )
            locked = True

            _verify_locked_inode(
                fh,
                lock_path,
                self._lock_path,
                pinned_root=pinned_root,
                lock_name=lock_name,
            )

            existing = _read_lock_info_from_handle(fh)
            if existing is not None and not _lock_info_is_stale(existing):
                raise ApplyLockError(
                    _lock_held_message(
                        self._lock_path,
                        lock_path,
                        existing,
                        pinned_root=pinned_root,
                        lock_name=lock_name,
                    )
                )

            now = time.time()
            pid = os.getpid()
            info = LockInfo(
                holder=f"{socket.gethostname()}:{pid}",
                acquired_at=now,
                manifest_hash=self._manifest_hash,
                expires_at=now + self._timeout,
                pid=pid,
                pid_start_time=_process_start_stamp(pid),
            )
            _write_lock_info_to_handle(fh, info)
            self._fh = fh
            self._lock_key = lock_key
            return info
        except Exception:
            if fh is not None:
                try:
                    if locked:
                        _unlock_handle(fh)
                finally:
                    fh.close()
            if lock_key is not None and self._fh is None:
                _release_process_lock(lock_key)
            self._close_pinned_root()
            raise

    def release(self) -> None:
        """Release the lock while preserving stable lock-file inode identity."""
        if self._fh is None:
            self._close_pinned_root()
            return

        fh = self._fh
        lock_key = self._lock_key
        self._fh = None
        self._lock_key = None
        try:
            fh.seek(0)
            fh.truncate(0)
            fh.flush()
            os.fsync(fh.fileno())
        except OSError:
            pass
        finally:
            try:
                _unlock_handle(fh)
            finally:
                fh.close()
                if lock_key is not None:
                    _release_process_lock(lock_key)
                self._close_pinned_root()

    def __enter__(self) -> LockInfo:
        return self.acquire()

    def __exit__(self, *_: object) -> None:
        self.release()


def _validate_manifest_filename(manifest_filename: str) -> str:
    if (
        not isinstance(manifest_filename, str)
        or not manifest_filename
        or not manifest_filename.strip()
    ):
        raise ValueError("manifest_filename must be a non-empty single basename")
    if "\x00" in manifest_filename:
        raise ValueError("manifest_filename contains a NUL byte")
    seps = {"/", "\\", os.sep}
    if os.altsep:
        seps.add(os.altsep)
    if any(sep in manifest_filename for sep in seps):
        raise ValueError(
            f"manifest_filename must not contain path separators: {manifest_filename!r}"
        )
    if manifest_filename in {".", ".."} or Path(manifest_filename).name != manifest_filename:
        raise ValueError(f"manifest_filename must be a single safe basename: {manifest_filename!r}")
    unsafe = is_windows_unsafe_path_name(manifest_filename)
    if unsafe is not None:
        raise ValueError(f"manifest_filename rejected: {unsafe}")
    return manifest_filename


def _manifest_hash(manifest_path: str) -> str:
    """SHA256 of manifest content for lock identity."""
    try:
        data = read_bytes_limited(
            Path(manifest_path),
            max_bytes=_lock_manifest_max_bytes(),
            label="lock manifest",
            limit_name="KEEPER_MANIFEST_LOCK_MAX_MANIFEST_BYTES",
        )
        return hashlib.sha256(data).hexdigest()[:12]
    except ResourceLimitError:
        return "unknown"


def _manifest_hash_in_root(root: TypedRoot, manifest_filename: str) -> str:
    """SHA256 of manifest content read strictly inside *root*."""
    from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

    try:
        data, _fst = km_fs.read_bytes_with_stat(
            root,
            manifest_filename,
            max_bytes=_lock_manifest_max_bytes(),
            label="lock manifest",
            limit_name="KEEPER_MANIFEST_LOCK_MAX_MANIFEST_BYTES",
        )
        return hashlib.sha256(data).hexdigest()[:12]
    except ResourceLimitError:
        return "unknown"


def _lock_key(lock_path: Path) -> Path:
    try:
        return lock_path.parent.resolve(strict=False) / lock_path.name
    except OSError:
        return lock_path.absolute()


def _open_lock_file_rw(lock_path: Path, display: str) -> BinaryIO:
    try:
        lst = os.lstat(lock_path)
    except FileNotFoundError:
        lst = None
    except OSError as exc:
        raise ApplyLockError(f"Could not open apply lock '{display}': {exc}") from exc

    if lst is not None:
        if (
            is_symlink_or_junction(lock_path)
            or stat.S_ISLNK(lst.st_mode)
            or not stat.S_ISREG(lst.st_mode)
        ):
            raise ApplyLockError(f"Refusing non-regular apply lock path '{display}'.")
        if os.name != "nt" and lst.st_nlink != 1:
            raise ApplyLockError(
                f"Refusing hardlinked apply lock path '{display}' (nlink={lst.st_nlink})."
            )

    from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

    abs_lock = lock_path.expanduser()
    if not abs_lock.is_absolute():
        abs_lock = Path.cwd() / abs_lock
    try:
        with km_fs.WorkspaceRoot(abs_lock.parent, label="apply lock") as lock_root:
            return km_fs.open_regular_rw_no_follow(
                lock_root,
                abs_lock.name,
                file_mode=0o600,
                reject_hardlinks=(os.name != "nt"),
                label="apply lock",
            )
    except ValueError as exc:
        msg = str(exc).lower()
        if "hardlink" in msg:
            raise ApplyLockError(f"Refusing hardlinked apply lock path '{display}'.") from exc
        if "symlink" in msg or "regular file" in msg:
            raise ApplyLockError(f"Refusing non-regular apply lock path '{display}'.") from exc
        raise ApplyLockError(f"Could not open apply lock '{display}': {exc}") from exc
    except OSError as exc:
        raise ApplyLockError(f"Could not open apply lock '{display}': {exc}") from exc


def _open_lock_file_rw_in_root(root: TypedRoot, lock_name: str, display: str) -> BinaryIO:
    from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

    try:
        return km_fs.open_regular_rw_no_follow(
            root,
            lock_name,
            file_mode=0o600,
            reject_hardlinks=(os.name != "nt"),
            label="apply lock",
        )
    except ValueError as exc:
        msg = str(exc).lower()
        if "hardlink" in msg:
            raise ApplyLockError(f"Refusing hardlinked apply lock path '{display}'.") from exc
        if "symlink" in msg or "regular file" in msg:
            raise ApplyLockError(f"Refusing non-regular apply lock path '{display}'.") from exc
        raise ApplyLockError(f"Could not open apply lock '{display}': {exc}") from exc
    except OSError as exc:
        raise ApplyLockError(f"Could not open apply lock '{display}': {exc}") from exc


def _verify_locked_inode(
    fh: BinaryIO,
    lock_path: Path,
    display: str,
    *,
    pinned_root: TypedRoot | None = None,
    lock_name: str | None = None,
) -> None:
    try:
        fst = os.fstat(fh.fileno())
        if (
            pinned_root is not None
            and lock_name is not None
            and os.name != "nt"
            and pinned_root.dir_fd is not None
        ):
            lst = os.stat(lock_name, dir_fd=pinned_root._pinned_fd(), follow_symlinks=False)
        elif (
            pinned_root is not None
            and lock_name is not None
            and pinned_root._win_handle is not None
        ):
            from keeper_manifest.core.boundaries import _win_ntfs  # noqa: PLC0415

            lst, attrs = _win_ntfs.stat_child(
                pinned_root._pinned_win_handle(), lock_name, label="apply lock"
            )
            if attrs & 0x0400:
                raise ApplyLockError(f"Refusing non-regular apply lock path '{display}'.")
        else:
            lst = os.lstat(lock_path)
    except OSError as exc:
        raise ApplyLockError(
            f"Apply lock disappeared during acquisition for '{display}': {exc}"
        ) from exc

    if not stat.S_ISREG(fst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise ApplyLockError(f"Refusing non-regular apply lock path '{display}'.")
    if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
        raise ApplyLockError(f"Apply lock inode changed during acquisition for '{display}'.")
    if os.name != "nt" and (fst.st_nlink != 1 or lst.st_nlink != 1):
        raise ApplyLockError(f"Refusing hardlinked apply lock path '{display}'.")


def _reserve_process_lock(lock_key: Path | tuple[int, int, str], lock_path: str) -> None:
    with _HELD_LOCKS_GUARD:
        if lock_key in _HELD_LOCKS:
            raise ApplyLockError(f"Apply lock held by current process for '{lock_path}'.")
        _HELD_LOCKS.add(lock_key)


def _release_process_lock(lock_key: Path | tuple[int, int, str]) -> None:
    with _HELD_LOCKS_GUARD:
        _HELD_LOCKS.discard(lock_key)


def _try_lock_handle(fh: BinaryIO) -> bool:
    if os.name == "nt":
        import msvcrt

        try:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
        except OSError:
            return False
        return True

    import fcntl

    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _unlock_handle(fh: BinaryIO) -> None:
    if os.name == "nt":
        import msvcrt

        try:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
        except OSError:
            pass
        return

    import fcntl

    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


def _read_lock_info_from_handle(fh: BinaryIO) -> LockInfo | None:
    try:
        size = os.fstat(fh.fileno()).st_size
        if size == 0:
            return None
        max_bytes = _lock_max_bytes()
        if size > max_bytes:
            return None
        fh.seek(0)
        raw = fh.read(max_bytes + 1)
    except OSError as exc:
        raise ApplyLockError(f"Could not read apply lock metadata: {exc}") from exc
    except ResourceLimitError:
        return None

    if len(raw) > _lock_max_bytes() or not raw.strip():
        return None

    try:
        data = json_loads_limited(
            raw,
            max_bytes=_lock_max_bytes(),
            max_depth=_lock_max_depth(),
            label="apply lock",
            byte_limit_name="KEEPER_MANIFEST_LOCK_MAX_BYTES",
            depth_limit_name="KEEPER_MANIFEST_LOCK_MAX_DEPTH",
        )
        if not isinstance(data, dict):
            raise ValueError("apply lock must be a JSON object")
        return LockInfo.from_dict({str(key): str(value) for key, value in data.items()})
    except (
        KeyError,
        ValueError,
        json.JSONDecodeError,
        UnicodeDecodeError,
        ResourceLimitError,
    ):
        return None


def _write_lock_info_to_handle(fh: BinaryIO, info: LockInfo) -> None:
    raw = json.dumps(info.to_dict(), sort_keys=True).encode("utf-8")
    fh.seek(0)
    fh.truncate(0)
    fh.write(raw)
    fh.write(b"\n")
    fh.flush()
    os.fsync(fh.fileno())


def _lock_info_is_stale(info: LockInfo) -> bool:
    if info.is_expired:
        return True

    pid = info.pid or _pid_from_holder(info.holder)
    if pid is None:
        return False
    if not _pid_exists(pid):
        return True
    if info.pid_start_time:
        current_start = _process_start_stamp(pid)
        return current_start is not None and current_start != info.pid_start_time
    return False


def _lock_held_message(
    lock_path_display: str,
    lock_path: Path,
    existing: LockInfo | None = None,
    *,
    pinned_root: TypedRoot | None = None,
    lock_name: str | None = None,
) -> str:
    if existing is None:
        if pinned_root is not None and lock_name is not None:
            existing = _read_lock_info_from_root(pinned_root, lock_name)
        else:
            existing = _read_lock_info_from_path(lock_path)
    if existing is None:
        return (
            f"Apply lock already held for '{lock_path_display}'. "
            "Wait for the active apply to finish."
        )
    age = max(0, int(time.time() - existing.acquired_at))
    expires_in = int(existing.expires_at - time.time())
    return (
        f"Apply lock held by '{existing.holder}' "
        f"(acquired {age}s ago, expires in {expires_in}s). "
        f"Wait or remove '{lock_path_display}' if the holder crashed."
    )


def _read_lock_info_from_root(root: TypedRoot, lock_name: str) -> LockInfo | None:
    from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

    max_bytes = _lock_max_bytes()
    try:
        raw, _fst = km_fs.read_bytes_with_stat(
            root,
            lock_name,
            max_bytes=max_bytes,
            reject_hardlinks=(os.name != "nt"),
            nonblock=True,
            label="apply lock",
            limit_name="KEEPER_MANIFEST_LOCK_MAX_BYTES",
        )
    except (OSError, ValueError, ResourceLimitError):
        return None
    if not raw.strip():
        return None
    try:
        data = json_loads_limited(
            raw,
            max_bytes=max_bytes,
            max_depth=_lock_max_depth(),
            label="apply lock",
            byte_limit_name="KEEPER_MANIFEST_LOCK_MAX_BYTES",
            depth_limit_name="KEEPER_MANIFEST_LOCK_MAX_DEPTH",
        )
        if not isinstance(data, dict):
            raise ValueError("apply lock must be a JSON object")
        return LockInfo.from_dict({str(key): str(value) for key, value in data.items()})
    except (
        KeyError,
        ValueError,
        json.JSONDecodeError,
        UnicodeDecodeError,
        ResourceLimitError,
    ):
        return None


def _read_lock_info_from_path(lock_path: Path) -> LockInfo | None:
    try:
        lst = os.lstat(lock_path)
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
            return None
        if os.name != "nt" and lst.st_nlink != 1:
            return None
        from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

        abs_lock = lock_path.expanduser()
        if not abs_lock.is_absolute():
            abs_lock = Path.cwd() / abs_lock
        max_bytes = _lock_max_bytes()
        with km_fs.WorkspaceRoot(abs_lock.parent, label="apply lock") as lock_root:
            raw, _fst = km_fs.read_bytes_with_stat(
                lock_root,
                abs_lock.name,
                max_bytes=max_bytes,
                reject_hardlinks=(os.name != "nt"),
                nonblock=True,
                label="apply lock",
                limit_name="KEEPER_MANIFEST_LOCK_MAX_BYTES",
            )
    except (OSError, ValueError, ResourceLimitError):
        return None
    if not raw.strip():
        return None
    try:
        data = json_loads_limited(
            raw,
            max_bytes=max_bytes,
            max_depth=_lock_max_depth(),
            label="apply lock",
            byte_limit_name="KEEPER_MANIFEST_LOCK_MAX_BYTES",
            depth_limit_name="KEEPER_MANIFEST_LOCK_MAX_DEPTH",
        )
        if not isinstance(data, dict):
            raise ValueError("apply lock must be a JSON object")
        return LockInfo.from_dict({str(key): str(value) for key, value in data.items()})
    except (
        KeyError,
        ValueError,
        json.JSONDecodeError,
        UnicodeDecodeError,
        ResourceLimitError,
    ):
        return None


def _parse_pid(raw: str | None) -> int | None:
    if not raw:
        return None
    try:
        pid = int(raw)
    except ValueError:
        return None
    return pid if pid > 0 else None


def _pid_from_holder(holder: str) -> int | None:
    return _parse_pid(holder.rsplit(":", 1)[-1])


def _pid_exists(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        # On Windows, os.kill(pid, 0) sends CTRL_C_EVENT to the target console
        # process instead of performing a POSIX liveness probe.
        import ctypes

        process_query_limited_information = 0x1000
        still_active = 259
        error_access_denied = 5
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(process_query_limited_information, False, pid)
        if not handle:
            return int(kernel32.GetLastError()) == error_access_denied
        try:
            exit_code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == still_active
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError as exc:
        return exc.errno == errno.EPERM
    return True


def _process_start_stamp(pid: int) -> str | None:
    if not _pid_exists(pid):
        return None

    if sys.platform.startswith("linux"):
        try:
            from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

            with km_fs.WorkspaceRoot(Path(f"/proc/{pid}"), label="proc") as proc_root:
                raw = km_fs.read_text(proc_root, "stat", max_bytes=64 * 1024, label="proc stat")
        except (OSError, ValueError):
            raw = ""
        if raw:
            try:
                after_comm = raw.rsplit(") ", 1)[1]
                fields = after_comm.split()
                return f"linux-starttime:{fields[19]}"
            except (IndexError, ValueError):
                pass

    if sys.platform == "win32":
        return _windows_process_start_stamp(pid)
    return _posix_process_start_stamp(pid)


def _posix_process_start_stamp(pid: int) -> str | None:
    ps_bin = next((p for p in ("/bin/ps", "/usr/bin/ps") if os.path.isfile(p)), None)
    if ps_bin is None:
        try:
            ps_bin = resolve_executable("ps")
        except (FileNotFoundError, ValueError):
            return None
    if not ps_bin:
        return None
    try:
        from keeper_manifest.core.boundaries import exec as km_exec  # noqa: PLC0415

        result = km_exec.TrustedToolExec(timeout=_PROCESS_START_TIMEOUT_SECONDS).run(
            [ps_bin, "-o", "lstart=", "-p", str(pid)],
            check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    stamp = result.stdout.strip()
    return f"ps-lstart:{stamp}" if stamp else None


def _windows_process_start_stamp(pid: int) -> str | None:
    # Prefer kernel32 GetProcessTimes (no subprocess; works on Server 2025 where WMIC.exe is removed).
    try:
        import ctypes
        from ctypes import wintypes

        process_query_limited_information = 0x1000
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(process_query_limited_information, False, pid)
        if handle:
            try:
                creation = wintypes.FILETIME()
                exit_ft = wintypes.FILETIME()
                kernel_ft = wintypes.FILETIME()
                user_ft = wintypes.FILETIME()
                if kernel32.GetProcessTimes(
                    handle,
                    ctypes.byref(creation),
                    ctypes.byref(exit_ft),
                    ctypes.byref(kernel_ft),
                    ctypes.byref(user_ft),
                ):
                    stamp_val = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
                    if stamp_val > 0:
                        return f"win-filetime:{stamp_val}"
            finally:
                kernel32.CloseHandle(handle)
    except Exception:  # noqa: BLE001 - fall back to WMIC when GetProcessTimes is unavailable
        pass

    wmic_bin: str | None = None
    if os.name == "nt":
        for sys_dir in trusted_system_path_dirs():
            candidate = Path(sys_dir) / "wbem" / "WMIC.exe"
            if candidate.is_file():
                wmic_bin = str(candidate)
                break
    if not wmic_bin:
        return None
    try:
        from keeper_manifest.core.boundaries import exec as km_exec  # noqa: PLC0415

        result = km_exec.TrustedToolExec(timeout=_PROCESS_START_TIMEOUT_SECONDS).run(
            [wmic_bin, "process", "where", f"ProcessId={pid}", "get", "CreationDate", "/value"],
            check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        if line.startswith("CreationDate="):
            stamp = line.split("=", 1)[1].strip()
            return f"wmic-creationdate:{stamp}" if stamp else None
    return None
