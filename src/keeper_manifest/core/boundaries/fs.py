"""Single-owner filesystem boundary with mandatory typed roots.

All file reads, atomic writes, directory creation, and locks require an
explicit typed root (:class:`WorkspaceRoot`, :class:`OperatorOutputRoot`, or
:class:`PrivateTempRoot`). There is no optional ``root=None`` fallback.
"""

from __future__ import annotations

import errno
import hashlib
import os
import secrets
import shutil
import stat
import sys
import tempfile
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO, Self

from keeper_manifest.core.path_guard import (
    _OS_ROOT_ALIAS_NAMES,
    _SUPPORTS_DIR_FD,
    _assert_trusted_dir_owner_and_mode,
    ensure_private_dir,
    is_canonical_os_root_alias,
    is_symlink_or_junction,
    is_windows_unsafe_path_name,
    open_dir_fd_no_follow,
    validate_repo_write_target,
    write_text_atomic_dirfd,
)
from keeper_manifest.core.resource_limits import ResourceLimitError, read_bytes_limited

_DEFAULT_MAX_READ_BYTES = 20 * 1024 * 1024
_MAX_PROJECTED_TOKEN_BYTES = 65536


def _dir_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)


def _o_nofollow() -> int:
    return getattr(os, "O_NOFOLLOW", 0)


class _TypedRootBase:
    """Base for mandatory typed filesystem roots pinned to an open ``dir_fd``."""

    path: Path
    label: str
    _dir_fd: int | None
    _root_id: tuple[int, int] | None

    def _pin_fd(self, canonical: Path, dir_fd: int) -> None:
        st = os.fstat(dir_fd)
        object.__setattr__(self, "path", canonical)
        object.__setattr__(self, "_dir_fd", dir_fd)
        object.__setattr__(self, "_root_id", (st.st_dev, st.st_ino))

    @property
    def dir_fd(self) -> int | None:
        """Return the pinned directory file descriptor, or ``None`` if closed."""
        return self._dir_fd

    def _pinned_fd(self) -> int:
        fd = self._dir_fd
        expected = self._root_id
        if fd is None or expected is None:
            raise RuntimeError(f"{self.label} root handle is closed")
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != expected:
            raise ValueError(f"{self.label} pinned directory identity changed")
        return fd

    def close(self) -> None:
        fd = getattr(self, "_dir_fd", None)
        if fd is not None:
            object.__setattr__(self, "_dir_fd", None)
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> Self:
        self._pinned_fd()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _validate_rel(self, rel_path: str | os.PathLike[str], *, check_repo_policy: bool) -> Path:
        raw = os.fspath(rel_path)
        if not raw or not raw.strip():
            raise ValueError(f"{self.label} target path must not be empty")
        if "\x00" in raw:
            raise ValueError(f"{self.label} target path contains a NUL byte")
        candidate = Path(raw)
        if candidate.is_absolute():
            # Convert only syntactically against the pinned canonical path; never
            # re-resolve the possibly swapped path on disk.
            root_norm = Path(os.path.normpath(os.fspath(self.path)))
            cand_norm = Path(os.path.normpath(raw))
            try:
                candidate = cand_norm.relative_to(root_norm)
            except ValueError as exc:
                raise ValueError(f"{self.label} target escapes root: {raw}") from exc
        if ".." in candidate.parts:
            raise ValueError(f"{self.label} target must not contain '..': {raw}")
        for part in candidate.parts:
            unsafe = is_windows_unsafe_path_name(part)
            if unsafe is not None:
                raise ValueError(f"{self.label} target rejected: {unsafe}")
        if check_repo_policy:
            validate_repo_write_target(candidate, label=self.label)
        return candidate

    def display_path(
        self, rel_path: str | os.PathLike[str], *, check_repo_policy: bool = False
    ) -> str:
        """Return a display-only string path beneath *self* (never an unpinned raw Path)."""
        self._pinned_fd()
        rel = self._validate_rel(rel_path, check_repo_policy=check_repo_policy)
        return str(self.path / rel)

    def clone_pinned(self) -> Self:
        """Return an independent handle pinned to the exact same open ``dir_fd`` inode."""
        dup_fd = os.dup(self._pinned_fd())
        clone = object.__new__(type(self))
        object.__setattr__(clone, "path", self.path)
        object.__setattr__(clone, "label", self.label)
        object.__setattr__(clone, "_dir_fd", dup_fd)
        object.__setattr__(clone, "_root_id", self._root_id)
        return clone


@dataclass(frozen=True)
class WorkspaceRoot(_TypedRootBase):
    """Untrusted repository or workspace directory pinned without following symlinks."""

    path: Path
    label: str = "workspace"
    _dir_fd: int | None = field(default=None, init=False, repr=False, compare=False)
    _root_id: tuple[int, int] | None = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        raw = Path(self.path).expanduser()
        if not raw.is_absolute():
            raw = raw.absolute()
        if is_symlink_or_junction(raw):
            raise ValueError(f"{self.label} root must not be a symlink or junction: {raw}")
        canonical, dir_fd = open_dir_fd_no_follow(
            raw,
            dir_flags=_dir_flags(),
            o_nofollow=_o_nofollow(),
            label=self.label,
        )
        try:
            self._pin_fd(canonical, dir_fd)
        except BaseException:
            os.close(dir_fd)
            raise


@dataclass(frozen=True)
class OperatorOutputRoot(_TypedRootBase):
    """Explicit operator-chosen output directory (creates directory with 0700 if absent)."""

    path: Path
    label: str = "operator-output"
    _dir_fd: int | None = field(default=None, init=False, repr=False, compare=False)
    _root_id: tuple[int, int] | None = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        raw = Path(self.path).expanduser()
        if not raw.is_absolute():
            raw = raw.absolute()
        if is_symlink_or_junction(raw):
            raise ValueError(f"{self.label} root must not be a symlink or junction: {raw}")
        ensured = ensure_private_dir(raw)
        canonical, dir_fd = open_dir_fd_no_follow(
            ensured,
            dir_flags=_dir_flags(),
            o_nofollow=_o_nofollow(),
            label=self.label,
        )
        try:
            self._pin_fd(canonical, dir_fd)
        except BaseException:
            os.close(dir_fd)
            raise


@dataclass(frozen=True)
class PrivateTempRoot(_TypedRootBase):
    """Fresh private 0700 temporary directory managed via :func:`private_temp_root`."""

    path: Path
    label: str = "private-temp"
    _dir_fd: int | None = field(default=None, init=False, repr=False, compare=False)
    _root_id: tuple[int, int] | None = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        raw = Path(self.path).expanduser().absolute()
        if is_symlink_or_junction(raw):
            raise ValueError(f"{self.label} root must not be a symlink or junction: {raw}")
        canonical, dir_fd = open_dir_fd_no_follow(
            raw,
            dir_flags=_dir_flags(),
            o_nofollow=_o_nofollow(),
            label=self.label,
        )
        try:
            self._pin_fd(canonical, dir_fd)
        except BaseException:
            os.close(dir_fd)
            raise


TypedRoot = WorkspaceRoot | OperatorOutputRoot | PrivateTempRoot


@contextmanager
def private_temp_root(*, prefix: str = "km-tmp-") -> Iterator[PrivateTempRoot]:
    """Create and yield a private 0700 :class:`PrivateTempRoot`, cleaned up on exit."""
    with tempfile.TemporaryDirectory(prefix=prefix) as raw_dir:
        path = Path(raw_dir)
        if os.name == "posix":
            os.chmod(path, 0o700)
        root = PrivateTempRoot(path)
        try:
            yield root
        finally:
            root.close()


def _require_root(root: TypedRoot) -> TypedRoot:
    if not isinstance(root, (WorkspaceRoot, OperatorOutputRoot, PrivateTempRoot)):
        raise TypeError(
            "core.boundaries.fs requires a typed root "
            "(WorkspaceRoot, OperatorOutputRoot, or PrivateTempRoot)"
        )
    return root


def _is_workspace_write(root: TypedRoot) -> bool:
    return isinstance(root, WorkspaceRoot)


def _walk_dirfd(
    root: TypedRoot,
    segments: tuple[str, ...],
    *,
    create: bool = False,
    mode: int = 0o700,
    label: str = "path",
) -> int:
    """Duplicate the pinned ``dir_fd`` and walk *segments* with ``O_DIRECTORY | O_NOFOLLOW``."""
    cur_fd = os.dup(root._pinned_fd())
    try:
        for segment in segments:
            if segment in {"", "."}:
                continue
            if segment == "..":
                raise ValueError(f"{label} contains forbidden '..' segment")
            if create:
                try:
                    os.mkdir(segment, mode, dir_fd=cur_fd)
                except FileExistsError:
                    pass
            try:
                next_fd = os.open(segment, _dir_flags() | _o_nofollow(), dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"{label} refused symlink segment: {segment!r}") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def read_bytes_with_stat(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    *,
    max_bytes: int = _DEFAULT_MAX_READ_BYTES,
    reject_hardlinks: bool = False,
    nonblock: bool = True,
    label: str = "file",
    limit_name: str = "MAX_READ_BYTES",
) -> tuple[bytes, os.stat_result]:
    """Read a regular file and return ``(data, fstat)`` via pinned ``dir_fd`` + ``O_NOFOLLOW``."""
    checked = _require_root(root)
    rel = checked._validate_rel(rel_path, check_repo_policy=False)
    if not rel.parts:
        raise ValueError(f"{label} path must name a file, not the root directory")
    if max_bytes <= 0:
        raise ValueError(f"{limit_name} must be positive")
    parent_fd = _walk_dirfd(checked, rel.parts[:-1], create=False, label=label)
    leaf = rel.parts[-1]
    o_nofollow = _o_nofollow()
    read_flags = (
        os.O_RDONLY
        | o_nofollow
        | (getattr(os, "O_NONBLOCK", 0) if nonblock else 0)
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        lst: os.stat_result | None = None
        if o_nofollow == 0:
            lst = os.lstat(leaf, dir_fd=parent_fd)
            if stat.S_ISLNK(lst.st_mode):
                raise ValueError(f"{label} refused symlink target: {rel}")
            if not stat.S_ISREG(lst.st_mode):
                raise ValueError(f"{label} target must be a regular file: {rel}")
        try:
            fd = os.open(leaf, read_flags, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"{label} refused symlink target: {rel}") from exc
            raise
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise ValueError(f"{label} target must be a regular file: {rel}")
            if lst is not None and (lst.st_dev, lst.st_ino) != (fst.st_dev, fst.st_ino):
                raise ValueError(f"{label} target changed during open: {rel}")
            if reject_hardlinks and fst.st_nlink != 1:
                raise ValueError(f"{label} refused hardlinked target: {rel}")
            if fst.st_size > max_bytes:
                raise ResourceLimitError(
                    f"{label} exceeds {limit_name}={max_bytes} bytes ({fst.st_size} bytes)"
                )
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                data = handle.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ResourceLimitError(
                    f"{label} exceeds {limit_name}={max_bytes} bytes while reading"
                )
            return data, fst
        finally:
            if fd >= 0:
                os.close(fd)
    finally:
        os.close(parent_fd)


def read_bytes(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    *,
    max_bytes: int = _DEFAULT_MAX_READ_BYTES,
    label: str = "file",
    limit_name: str = "MAX_READ_BYTES",
) -> bytes:
    """Read a regular file strictly beneath *root* via its pinned ``dir_fd`` + ``O_NOFOLLOW``."""
    data, _fst = read_bytes_with_stat(
        root,
        rel_path,
        max_bytes=max_bytes,
        label=label,
        limit_name=limit_name,
    )
    return data


def read_projected_token_file(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = _MAX_PROJECTED_TOKEN_BYTES,
    label: str = "oidc-token",
) -> bytes:
    """Read a projected token mount file (allows symlinks such as K8s ``token -> ..data/token``)."""
    raw = os.fspath(path)
    if not raw or not raw.strip():
        raise ValueError(f"{label} path must not be empty")
    if "\x00" in raw:
        raise ValueError(f"{label} path contains a NUL byte")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError(f"{label} max_bytes must be a positive integer")
    if max_bytes > _MAX_PROJECTED_TOKEN_BYTES:
        raise ValueError(f"{label} max_bytes must not exceed {_MAX_PROJECTED_TOKEN_BYTES}")
    st = os.stat(raw)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} target must be a regular file")
    if st.st_size > max_bytes:
        raise ResourceLimitError(
            f"{label} exceeds max_bytes={max_bytes} bytes ({st.st_size} bytes)"
        )
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(raw, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"{label} target must be a regular file")
        chunks = bytearray()
        while len(chunks) <= max_bytes:
            chunk = os.read(fd, max_bytes + 1 - len(chunks))
            if not chunk:
                break
            chunks.extend(chunk)
        if len(chunks) > max_bytes:
            raise ResourceLimitError(f"{label} exceeds max_bytes={max_bytes} bytes while reading")
        return bytes(chunks)
    finally:
        os.close(fd)


def read_text(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    *,
    max_bytes: int = _DEFAULT_MAX_READ_BYTES,
    label: str = "file",
    limit_name: str = "MAX_READ_BYTES",
    encoding: str = "utf-8",
) -> str:
    """Read a UTF-8 regular file strictly beneath *root* via its pinned ``dir_fd`` + ``O_NOFOLLOW``."""
    data = read_bytes(root, rel_path, max_bytes=max_bytes, label=label, limit_name=limit_name)
    return data.decode(encoding)


def _validate_mode(
    mode: int,
    *,
    label: str,
    is_dir: bool = False,
    allow_executable: bool = False,
) -> int:
    if isinstance(mode, bool) or not isinstance(mode, int):
        raise ValueError(f"{label} mode must be an integer")
    if mode < 0 or mode > 0o7777:
        raise ValueError(f"{label} mode out of range: {oct(mode)}")
    if mode & 0o7000:
        raise ValueError(f"{label} mode must not set setuid/setgid/sticky bits: {oct(mode)}")
    if mode & 0o077:
        raise ValueError(f"{label} mode must not grant group or other permissions: {oct(mode)}")
    if not is_dir and not allow_executable and (mode & 0o111):
        raise ValueError(
            f"{label} mode must not set execute bits without allow_executable=True: {oct(mode)}"
        )
    return mode


def mkdir(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    *,
    mode: int = 0o700,
) -> Path:
    """Create a directory strictly beneath *root* via its pinned ``dir_fd``."""
    checked = _require_root(root)
    checked_mode = _validate_mode(mode, label=checked.label, is_dir=True)
    rel = checked._validate_rel(rel_path, check_repo_policy=_is_workspace_write(checked))
    dir_fd = _walk_dirfd(checked, rel.parts, create=True, mode=checked_mode, label=checked.label)
    try:
        if os.name == "posix" and hasattr(os, "fchmod"):
            os.fchmod(dir_fd, checked_mode)
    finally:
        os.close(dir_fd)
    return checked.path / rel


def write_text_atomic(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    content: str,
    *,
    mode: int = 0o600,
    allow_executable: bool = False,
    label: str = "output",
) -> Path:
    """Atomically write UTF-8 text strictly beneath *root* using its pinned ``dir_fd``."""
    checked = _require_root(root)
    checked_mode = _validate_mode(
        mode, label=label, is_dir=False, allow_executable=allow_executable
    )
    rel = checked._validate_rel(rel_path, check_repo_policy=_is_workspace_write(checked))
    return write_text_atomic_dirfd(
        rel,
        content,
        label=label,
        mode=checked_mode,
        root_fd=checked._pinned_fd(),
        root_display=checked.path,
    )


def write_bytes_atomic(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    data: bytes,
    *,
    mode: int = 0o600,
    allow_executable: bool = False,
    label: str = "output",
) -> Path:
    """Atomically write raw bytes strictly beneath *root* using its pinned ``dir_fd``."""
    checked = _require_root(root)
    checked_mode = _validate_mode(
        mode, label=label, is_dir=False, allow_executable=allow_executable
    )
    rel = checked._validate_rel(rel_path, check_repo_policy=_is_workspace_write(checked))
    if not rel.parts:
        raise ValueError(f"{label} path must name a file, not the root directory")
    cur_fd = _walk_dirfd(checked, rel.parts[:-1], create=True, mode=0o700, label=label)
    try:
        leaf = rel.parts[-1]
        tmp_name = f".{leaf}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        create_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | _o_nofollow()
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(tmp_name, create_flags, checked_mode, dir_fd=cur_fd)
        try:
            with os.fdopen(fd, "wb") as handle:
                if os.name == "posix" and hasattr(os, "fchmod"):
                    os.fchmod(handle.fileno(), checked_mode)
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            # Reject existing symlink or non-regular target before rename.
            try:
                existing = os.lstat(leaf, dir_fd=cur_fd)
                if not stat.S_ISREG(existing.st_mode):
                    raise ValueError(f"refusing to overwrite non-regular target: {leaf!r}")
            except FileNotFoundError:
                pass
            os.replace(tmp_name, leaf, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
        except BaseException:
            try:
                os.unlink(tmp_name, dir_fd=cur_fd)
            except OSError:
                pass
            raise
        return checked.path / rel
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"{label} refused symlink component in {rel}") from exc
        raise
    finally:
        os.close(cur_fd)


def unlink_if_exists(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    *,
    label: str = "file",
) -> bool:
    """Unlink a regular file beneath *root* via its pinned ``dir_fd`` without following symlinks."""
    checked = _require_root(root)
    rel = checked._validate_rel(rel_path, check_repo_policy=_is_workspace_write(checked))
    if not rel.parts:
        raise ValueError(f"{label} path must name a file, not the root directory")
    try:
        cur_fd = _walk_dirfd(checked, rel.parts[:-1], create=False, label=label)
    except FileNotFoundError:
        return False
    try:
        leaf = rel.parts[-1]
        try:
            st = os.lstat(leaf, dir_fd=cur_fd)
        except FileNotFoundError:
            return False
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing to unlink non-regular target: {label}")
        os.unlink(leaf, dir_fd=cur_fd)
        return True
    finally:
        os.close(cur_fd)


def assert_regular_or_missing_no_follow(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    *,
    label: str = "file",
) -> None:
    """Verify *rel_path* beneath *root* is absent or a regular file with no symlink segments."""
    checked = _require_root(root)
    rel = checked._validate_rel(rel_path, check_repo_policy=False)
    if not rel.parts:
        raise ValueError(f"{label} path must name a file, not the root directory")
    try:
        cur_fd = _walk_dirfd(checked, rel.parts[:-1], create=False, label=label)
    except FileNotFoundError:
        return
    try:
        try:
            st = os.lstat(rel.parts[-1], dir_fd=cur_fd)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} refused symlink or non-regular target: {rel}")
    finally:
        os.close(cur_fd)


def iter_regular_files_no_follow(
    root: TypedRoot,
    *,
    suffixes: tuple[str, ...] = (),
    reject_symlink_matching_suffix: bool = False,
) -> list[Path]:
    """Enumerate relative regular files beneath *root* via pinned ``dir_fd`` without following symlinks."""
    checked = _require_root(root)
    if (
        os.open in os.supports_dir_fd
        and os.lstat in os.supports_dir_fd
        and getattr(os, "O_DIRECTORY", None) is not None
        and getattr(os, "O_NOFOLLOW", None) is not None
    ):
        dir_flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        results: list[Path] = []
        stack: list[tuple[tuple[str, ...], int]] = [((), os.dup(checked._pinned_fd()))]
        try:
            while stack:
                prefix, cur_fd = stack.pop()
                child_dirs: list[tuple[tuple[str, ...], int]] = []
                try:
                    for name in sorted(os.listdir(cur_fd)):
                        if name in {"", ".", ".."}:
                            continue
                        try:
                            st = os.lstat(name, dir_fd=cur_fd)
                        except OSError:
                            continue
                        matches_suffix = not suffixes or name.endswith(suffixes)
                        if stat.S_ISLNK(st.st_mode):
                            if reject_symlink_matching_suffix and matches_suffix:
                                raise ValueError(f"refusing to follow symlink file: {name}")
                            continue
                        if stat.S_ISDIR(st.st_mode):
                            try:
                                next_fd = os.open(name, dir_flags, dir_fd=cur_fd)
                            except OSError as exc:
                                if exc.errno == errno.ELOOP:
                                    continue
                                raise
                            child_dirs.append(((*prefix, name), next_fd))
                        elif stat.S_ISREG(st.st_mode) and matches_suffix:
                            results.append(Path(*prefix, name))
                except BaseException:
                    for _, pending_fd in child_dirs:
                        os.close(pending_fd)
                    raise
                finally:
                    os.close(cur_fd)
                stack.extend(reversed(child_dirs))
        finally:
            for _, remaining_fd in stack:
                os.close(remaining_fd)
        return results

    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(checked.path, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not is_symlink_or_junction(Path(dirpath) / d))
        for fname in sorted(filenames):
            matches_suffix = not suffixes or fname.endswith(suffixes)
            if not matches_suffix:
                continue
            full = Path(dirpath) / fname
            if is_symlink_or_junction(full):
                if reject_symlink_matching_suffix:
                    raise ValueError(f"refusing to follow symlink file: {fname}")
                continue
            found.append(full.relative_to(checked.path))
    return found


def exists(root: TypedRoot, rel_path: str | os.PathLike[str]) -> bool:
    """Return True if *rel_path* exists strictly beneath *root* via its pinned ``dir_fd``."""
    checked = _require_root(root)
    rel = checked._validate_rel(rel_path, check_repo_policy=False)
    if not rel.parts:
        checked._pinned_fd()
        return True
    try:
        cur_fd = _walk_dirfd(checked, rel.parts[:-1], create=False, label=checked.label)
    except (FileNotFoundError, NotADirectoryError, ValueError):
        return False
    try:
        os.lstat(rel.parts[-1], dir_fd=cur_fd)
        return True
    except OSError:
        return False
    finally:
        os.close(cur_fd)


def chmod_regular_no_follow(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    mode: int,
    *,
    label: str = "file",
) -> bool:
    """Restrict permissions on a regular file beneath *root* without following symlinks."""
    checked = _require_root(root)
    checked_mode = _validate_mode(mode, label=label, is_dir=False, allow_executable=False)
    rel = checked._validate_rel(rel_path, check_repo_policy=_is_workspace_write(checked))
    if not rel.parts:
        raise ValueError(f"{label} path must name a file, not the root directory")
    try:
        cur_fd = _walk_dirfd(checked, rel.parts[:-1], create=False, label=label)
    except FileNotFoundError:
        return False
    try:
        leaf = rel.parts[-1]
        o_nofollow = _o_nofollow()
        lst: os.stat_result | None = None
        if o_nofollow == 0:
            try:
                lst = os.lstat(leaf, dir_fd=cur_fd)
            except FileNotFoundError:
                return False
            if stat.S_ISLNK(lst.st_mode):
                raise ValueError(f"{label} refused symlink target: {rel}")
            if not stat.S_ISREG(lst.st_mode):
                raise ValueError(f"{label} target must be a regular file: {rel}")
        flags = (
            os.O_RDONLY | o_nofollow | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(leaf, flags, dir_fd=cur_fd)
        except FileNotFoundError:
            return False
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"{label} refused symlink target: {rel}") from exc
            raise
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise ValueError(f"{label} target must be a regular file: {rel}")
            if lst is not None and (lst.st_dev, lst.st_ino) != (fst.st_dev, fst.st_ino):
                raise ValueError(f"{label} target changed during open: {rel}")
            if os.name == "posix" and hasattr(os, "fchmod"):
                os.fchmod(fd, checked_mode)
            return True
        finally:
            os.close(fd)
    finally:
        os.close(cur_fd)


def open_regular_rw_no_follow(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    *,
    file_mode: int = 0o600,
    reject_hardlinks: bool = True,
    label: str = "lock",
) -> BinaryIO:
    """Open or create an unlocked regular ``r+b`` file beneath *root* without following symlinks."""
    checked = _require_root(root)
    checked_mode = _validate_mode(file_mode, label=label, is_dir=False, allow_executable=False)
    rel = checked._validate_rel(rel_path, check_repo_policy=_is_workspace_write(checked))
    if not rel.parts:
        raise ValueError(f"{label} path must name a file, not the root directory")
    cur_fd = _walk_dirfd(checked, rel.parts[:-1], create=True, mode=0o700, label=label)
    try:
        leaf = rel.parts[-1]
        o_nofollow = _o_nofollow()
        if o_nofollow == 0:
            try:
                existing = os.lstat(leaf, dir_fd=cur_fd)
                if stat.S_ISLNK(existing.st_mode):
                    raise ValueError(f"{label} refused symlink target: {rel}")
                if not stat.S_ISREG(existing.st_mode):
                    raise ValueError(f"{label} target must be a regular file: {rel}")
            except FileNotFoundError:
                pass
        flags = (
            os.O_RDWR
            | os.O_CREAT
            | o_nofollow
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(leaf, flags, checked_mode, dir_fd=cur_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"{label} refused symlink target: {rel}") from exc
            raise
    finally:
        os.close(cur_fd)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"{label} target must be a regular file")
        if reject_hardlinks and fst.st_nlink != 1:
            raise ValueError(f"{label} refused hardlinked target: {rel}")
        if os.name == "posix" and hasattr(os, "fchmod"):
            os.fchmod(fd, checked_mode)
    except BaseException:
        os.close(fd)
        raise
    handle: BinaryIO = os.fdopen(fd, "r+b")  # type: ignore[assignment]
    return handle


@contextmanager
def open_locked_binary(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    *,
    mode: str = "a+b",
    file_mode: int = 0o600,
    label: str = "lock",
) -> Iterator[BinaryIO]:
    """Open a regular file beneath *root* under an exclusive advisory ``flock`` via pinned ``dir_fd``."""
    checked = _require_root(root)
    checked_file_mode = _validate_mode(file_mode, label=label, is_dir=False, allow_executable=False)
    rel = checked._validate_rel(rel_path, check_repo_policy=_is_workspace_write(checked))
    if mode not in {"rb", "r+b", "a+b", "wb"}:
        raise ValueError(f"Unsupported locked file mode: {mode!r}")
    if not rel.parts:
        raise ValueError(f"{label} path must name a file, not the root directory")
    cur_fd = _walk_dirfd(checked, rel.parts[:-1], create=True, mode=0o700, label=label)
    try:
        flags = _o_nofollow() | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
        if mode == "rb":
            flags |= os.O_RDONLY
        elif mode == "r+b":
            flags |= os.O_RDWR
        elif mode == "a+b":
            flags |= os.O_RDWR | os.O_CREAT | os.O_APPEND
        else:
            flags |= os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        try:
            fd = os.open(rel.parts[-1], flags, checked_file_mode, dir_fd=cur_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"{label} refused symlink target: {rel}") from exc
            raise
    finally:
        os.close(cur_fd)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"{label} target must be a regular file")
        if os.name == "posix" and hasattr(os, "fchmod") and mode != "rb":
            os.fchmod(fd, checked_file_mode)
    except BaseException:
        os.close(fd)
        raise
    handle: BinaryIO = os.fdopen(fd, mode)  # type: ignore[assignment]
    fcntl_mod = None
    if os.name == "posix":
        import fcntl

        fcntl_mod = fcntl
        fcntl_mod.flock(handle.fileno(), fcntl_mod.LOCK_EX)
    try:
        yield handle
    finally:
        if fcntl_mod is not None:
            try:
                fcntl_mod.flock(handle.fileno(), fcntl_mod.LOCK_UN)
            except OSError:
                pass
        handle.close()


def reject_symlink_path(
    path: str | os.PathLike[str],
    *,
    check_children: bool = False,
    label: str = "migration",
) -> Path:
    """Reject symlinked paths or parent segments BEFORE calling ``.resolve()``."""
    raw_value = os.fspath(path)
    if "\x00" in raw_value:
        raise ValueError(f"{label} path contains a NUL byte")
    expanded = Path(raw_value).expanduser()
    if is_symlink_or_junction(expanded):
        raise ValueError(f"refusing symlinked {label} path: {expanded}")
    for candidate in expanded.parents:
        if is_symlink_or_junction(candidate) and not is_canonical_os_root_alias(candidate):
            raise ValueError(f"refusing symlinked {label} path: {candidate}")
    if check_children and expanded.exists():
        if not expanded.is_dir():
            raise ValueError(f"{label} output path is not a directory: {expanded}")
        for root, dirs, names in os.walk(expanded, followlinks=False):
            root_path = Path(root)
            for entry_name in (*dirs, *names):
                child = root_path / entry_name
                if is_symlink_or_junction(child):
                    raise ValueError(f"refusing symlink inside {label} output directory: {child}")
    return expanded


def _dir_flags_nofollow() -> int:
    return (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )


def _open_or_mkdir_dirfd(path: Path, *, mode: int = 0o700, label: str = "migration") -> int:
    """Open *path* from filesystem anchor with ``O_DIRECTORY | O_NOFOLLOW`` without chmod'ing parents."""
    abs_path = path if path.is_absolute() else Path.cwd() / path
    clean_parts: list[str] = []
    for part in abs_path.parts:
        if part == ".":
            continue
        if part == "..":
            raise ValueError(f"refusing '..' segment in {label} path: {path}")
        clean_parts.append(part)
    if not clean_parts:
        raise ValueError(f"invalid {label} path: {path}")
    anchor = clean_parts[0]
    walk_parts = clean_parts[1:]
    if sys.platform == "darwin" and walk_parts and walk_parts[0] in _OS_ROOT_ALIAS_NAMES:
        sys_link = Path(anchor) / walk_parts[0]
        try:
            if sys_link.is_symlink() and os.readlink(sys_link) in {
                f"private/{walk_parts[0]}",
                f"/private/{walk_parts[0]}",
            }:
                walk_parts = ["private", *walk_parts]
        except OSError:
            pass
    flags = _dir_flags_nofollow()
    cur_fd = os.open(anchor, flags)
    try:
        for seg in walk_parts:
            try:
                next_fd = os.open(seg, flags, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(seg, mode, dir_fd=cur_fd)
                next_fd = os.open(seg, flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"refusing symlink inside {label} path: {path}") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
    except BaseException:
        os.close(cur_fd)
        raise
    return cur_fd


def _open_sub_dirfd(
    root_fd: int,
    parts: tuple[str, ...],
    *,
    create: bool = False,
    mode: int = 0o700,
    created_log: list[tuple[str, ...]] | None = None,
    label: str = "migration",
) -> int:
    """Open relative subdir beneath *root_fd* using ``O_DIRECTORY | O_NOFOLLOW``."""
    flags = _dir_flags_nofollow()
    cur_fd = os.dup(root_fd)
    try:
        for idx, seg in enumerate(parts):
            try:
                next_fd = os.open(seg, flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(seg, mode, dir_fd=cur_fd)
                if created_log is not None:
                    created_log.append(parts[: idx + 1])
                next_fd = os.open(seg, flags, dir_fd=cur_fd)
                if hasattr(os, "fchmod"):
                    os.fchmod(next_fd, mode)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"refusing symlink inside {label} directory: {seg}") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
    except BaseException:
        os.close(cur_fd)
        raise
    return cur_fd


def _rmtree_dirfd(parent_fd: int, name: str) -> None:
    """Recursively remove *name* strictly beneath *parent_fd* without following symlinks."""
    flags = _dir_flags_nofollow()
    try:
        sub_fd = os.open(name, flags, dir_fd=parent_fd)
    except OSError:
        return
    try:
        with os.scandir(sub_fd) as it:
            entries = list(it)
        for entry in entries:
            try:
                st = os.stat(entry.name, dir_fd=sub_fd, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                    _rmtree_dirfd(sub_fd, entry.name)
                else:
                    os.unlink(entry.name, dir_fd=sub_fd)
            except OSError:
                pass
    finally:
        os.close(sub_fd)
    try:
        os.rmdir(name, dir_fd=parent_fd)
    except OSError:
        pass


def rmtree_no_follow(path: str | os.PathLike[str], *, ignore_errors: bool = True) -> None:
    """Recursively remove *path* without following symlinks at the root or entries."""
    target = Path(path).expanduser()
    if not target.is_absolute():
        target = target.absolute()
    if is_symlink_or_junction(target):
        if ignore_errors:
            return
        raise ValueError(f"refusing to recursively remove symlink or junction: {target}")
    if _SUPPORTS_DIR_FD:
        try:
            _parent_canonical, parent_fd = open_dir_fd_no_follow(
                target.parent,
                dir_flags=_dir_flags(),
                o_nofollow=_o_nofollow(),
                label="rmtree parent",
            )
        except OSError:
            if ignore_errors:
                return
            raise
        try:
            try:
                st = os.stat(target.name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                return
            except OSError:
                if ignore_errors:
                    return
                raise
            if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
                if ignore_errors:
                    return
                raise ValueError(f"refusing to rmtree non-directory target: {target}")
            _rmtree_dirfd(parent_fd, target.name)
            return
        finally:
            os.close(parent_fd)
    shutil.rmtree(target, ignore_errors=ignore_errors)


def rmdir_if_empty_no_follow(path: str | os.PathLike[str], *, label: str = "directory") -> bool:
    """Remove an empty directory without following symlinks or junctions at *path* or its parent.

    Returns ``False`` when *path* does not exist, ``True`` when removed. Raises
    ``ValueError`` if *path* is a symlink/junction or non-directory, and raises
    ``OSError`` if the directory is non-empty or cannot be opened/removed safely.
    """
    target = Path(path).expanduser()
    if not target.is_absolute():
        target = target.absolute()
    if is_symlink_or_junction(target):
        raise ValueError(f"refusing to rmdir symlink or junction: {label}")
    if _SUPPORTS_DIR_FD:
        try:
            _parent_canonical, parent_fd = open_dir_fd_no_follow(
                target.parent,
                dir_flags=_dir_flags(),
                o_nofollow=_o_nofollow(),
                label=f"{label} parent",
            )
        except FileNotFoundError:
            return False
        try:
            try:
                st = os.stat(target.name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                return False
            if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
                raise ValueError(f"refusing to rmdir non-directory target: {label}")
            os.rmdir(target.name, dir_fd=parent_fd)
            return True
        finally:
            os.close(parent_fd)
    try:
        st_fb = target.lstat()
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st_fb.st_mode) or not stat.S_ISDIR(st_fb.st_mode):
        raise ValueError(f"refusing to rmdir symlink or non-directory target: {label}")
    target.rmdir()
    return True


def _write_staged_file(path: Path, content: str, *, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _o_nofollow() | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags, mode)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _publish_staged_bundle_dirfd(
    target_dir: Path,
    normalized_items: Sequence[tuple[PurePosixPath, str, int]],
    *,
    receipt_filename: str,
    build_receipt: Callable[[list[dict[str, Any]]], tuple[dict[str, Any], str]],
    validate_artifact: Callable[[PurePosixPath, str], str | None] | None,
    stage_prefix: str,
    backup_prefix: str,
    max_file_bytes: int,
    limit_name: str,
    label: str,
) -> dict[str, Any]:
    """Anchor staging, validation, commit, and rollback strictly on ``dir_fd`` handles."""
    parent_dir = target_dir.parent if str(target_dir.parent) != "" else Path(".")
    target_name = target_dir.name
    if not target_name or target_name in {".", ".."}:
        raise ValueError(f"invalid {label} directory name: {target_dir}")
    parent_fd = _open_or_mkdir_dirfd(parent_dir, mode=0o700, label=label)
    try:
        _assert_trusted_dir_owner_and_mode(
            os.fstat(parent_fd),
            label=f"{label} parent directory: {parent_dir}",
            allow_sticky_shared=True,
        )
    except BaseException:
        os.close(parent_fd)
        raise
    dir_flags = _dir_flags_nofollow()
    o_nofollow = _o_nofollow()
    file_write_flags = (
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow | getattr(os, "O_CLOEXEC", 0)
    )
    file_read_flags = os.O_RDONLY | o_nofollow | getattr(os, "O_CLOEXEC", 0)
    stage_name = f"{stage_prefix}{secrets.token_hex(8)}"
    stage_fd: int | None = None
    stage_id: tuple[int, int] | None = None
    target_fd: int | None = None
    backup_name: str | None = None
    backup_fd: int | None = None
    try:
        os.mkdir(stage_name, 0o700, dir_fd=parent_fd)
        opened_stage_fd = os.open(stage_name, dir_flags, dir_fd=parent_fd)
        stage_st = os.fstat(opened_stage_fd)
        try:
            _assert_trusted_dir_owner_and_mode(
                stage_st,
                label=f"{label} staging directory",
                allow_sticky_shared=False,
                require_exact_euid=True,
            )
        except BaseException:
            os.close(opened_stage_fd)
            stage_name = ""
            raise
        stage_fd = opened_stage_fd
        stage_id = (stage_st.st_dev, stage_st.st_ino)
        if hasattr(os, "fchmod"):
            os.fchmod(stage_fd, 0o700)
        receipt_artifacts: list[dict[str, Any]] = []
        for rel_posix, content, file_mode in normalized_items:
            sub_fd = _open_sub_dirfd(
                stage_fd, rel_posix.parts[:-1], create=True, mode=0o700, label=label
            )
            leaf = rel_posix.parts[-1]
            try:
                wfd = os.open(leaf, file_write_flags, file_mode, dir_fd=sub_fd)
                if hasattr(os, "fchmod"):
                    os.fchmod(wfd, file_mode)
                data = content.encode("utf-8")
                view = memoryview(data)
                written = 0
                try:
                    while written < len(view):
                        written += os.write(wfd, view[written:])
                    os.fsync(wfd)
                finally:
                    os.close(wfd)
                detected_schema = (
                    validate_artifact(rel_posix, content) if validate_artifact is not None else None
                )
                rfd = os.open(leaf, file_read_flags, dir_fd=sub_fd)
                try:
                    rst = os.fstat(rfd)
                    if not stat.S_ISREG(rst.st_mode):
                        raise ValueError(f"staged artifact is not a regular file: {rel_posix}")
                    chunks: list[bytes] = []
                    total = 0
                    while True:
                        chunk = os.read(rfd, min(65536, max_file_bytes + 1 - total))
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_file_bytes:
                            raise ValueError(
                                f"staged artifact {rel_posix.as_posix()} exceeds "
                                f"{limit_name}={max_file_bytes}"
                            )
                        chunks.append(chunk)
                    raw_bytes = b"".join(chunks)
                finally:
                    os.close(rfd)
            finally:
                os.close(sub_fd)
            receipt_artifacts.append(
                {
                    "path": rel_posix.as_posix(),
                    "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                    "bytes": len(raw_bytes),
                    "schema": detected_schema,
                    "mode": f"{file_mode:04o}",
                }
            )

        receipt_doc, receipt_text = build_receipt(receipt_artifacts)
        receipt_bytes = receipt_text.encode("utf-8")
        r_wfd = os.open(receipt_filename, file_write_flags, 0o600, dir_fd=stage_fd)
        if hasattr(os, "fchmod"):
            os.fchmod(r_wfd, 0o600)
        try:
            view = memoryview(receipt_bytes)
            written = 0
            while written < len(view):
                written += os.write(r_wfd, view[written:])
            os.fsync(r_wfd)
        finally:
            os.close(r_wfd)

        try:
            existing_target = os.stat(target_name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            existing_target = None

        if existing_target is None:
            cur_stage = os.stat(stage_name, dir_fd=parent_fd, follow_symlinks=False)
            if (cur_stage.st_dev, cur_stage.st_ino) != stage_id:
                stage_name = ""
                raise ValueError(f"{label} staging directory changed during publish: {target_dir}")
            os.rename(stage_name, target_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            stage_name = ""
            try:
                os.fsync(parent_fd)
            except OSError:
                pass
            return receipt_doc

        _assert_trusted_dir_owner_and_mode(
            existing_target,
            label=f"output target: {target_dir}",
            allow_sticky_shared=False,
        )
        opened_target_fd = os.open(target_name, dir_flags, dir_fd=parent_fd)
        opened_target_st = os.fstat(opened_target_fd)
        if (opened_target_st.st_dev, opened_target_st.st_ino) != (
            existing_target.st_dev,
            existing_target.st_ino,
        ):
            os.close(opened_target_fd)
            raise ValueError(f"{label} directory changed during publish: {target_dir}")
        try:
            _assert_trusted_dir_owner_and_mode(
                opened_target_st,
                label=f"output target: {target_dir}",
                allow_sticky_shared=False,
            )
        except BaseException:
            os.close(opened_target_fd)
            raise
        target_fd = opened_target_fd
        prev_mode = stat.S_IMODE(opened_target_st.st_mode)
        if hasattr(os, "fchmod"):
            os.fchmod(target_fd, 0o700)

        backup_name = f"{backup_prefix}{secrets.token_hex(8)}"
        os.mkdir(backup_name, 0o700, dir_fd=parent_fd)
        opened_backup_fd = os.open(backup_name, dir_flags, dir_fd=parent_fd)
        try:
            _assert_trusted_dir_owner_and_mode(
                os.fstat(opened_backup_fd),
                label=f"{label} backup directory",
                allow_sticky_shared=False,
                require_exact_euid=True,
            )
        except BaseException:
            os.close(opened_backup_fd)
            backup_name = None
            raise
        backup_fd = opened_backup_fd

        backed_up: list[PurePosixPath] = []
        created_files: list[PurePosixPath] = []
        created_dirs: list[tuple[str, ...]] = []
        commit_order: list[PurePosixPath] = [item[0] for item in normalized_items]
        commit_order.append(PurePosixPath(receipt_filename))
        try:
            for rel_posix in commit_order:
                dir_parts = rel_posix.parts[:-1]
                leaf = rel_posix.parts[-1]
                src_sub_fd = _open_sub_dirfd(stage_fd, dir_parts, create=False, label=label)
                dst_sub_fd = _open_sub_dirfd(
                    target_fd,
                    dir_parts,
                    create=True,
                    mode=0o700,
                    created_log=created_dirs,
                    label=label,
                )
                try:
                    try:
                        dst_st = os.stat(leaf, dir_fd=dst_sub_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        dst_st = None
                    if dst_st is not None:
                        if stat.S_ISLNK(dst_st.st_mode) or stat.S_ISDIR(dst_st.st_mode):
                            raise ValueError(
                                f"refusing symlink or directory at {label} destination: {rel_posix}"
                            )
                        bak_sub_fd = _open_sub_dirfd(
                            backup_fd, dir_parts, create=True, mode=0o700, label=label
                        )
                        try:
                            os.rename(leaf, leaf, src_dir_fd=dst_sub_fd, dst_dir_fd=bak_sub_fd)
                        finally:
                            os.close(bak_sub_fd)
                        backed_up.append(rel_posix)
                    else:
                        created_files.append(rel_posix)
                    os.rename(leaf, leaf, src_dir_fd=src_sub_fd, dst_dir_fd=dst_sub_fd)
                finally:
                    os.close(src_sub_fd)
                    os.close(dst_sub_fd)
        except BaseException as commit_exc:
            for rel_posix in reversed(created_files):
                try:
                    dst_sub_fd = _open_sub_dirfd(
                        target_fd, rel_posix.parts[:-1], create=False, label=label
                    )
                    try:
                        os.unlink(rel_posix.parts[-1], dir_fd=dst_sub_fd)
                    finally:
                        os.close(dst_sub_fd)
                except OSError:
                    pass
            restore_failures: list[str] = []
            for rel_posix in reversed(backed_up):
                try:
                    bak_sub_fd = _open_sub_dirfd(
                        backup_fd, rel_posix.parts[:-1], create=False, label=label
                    )
                    dst_sub_fd = _open_sub_dirfd(
                        target_fd, rel_posix.parts[:-1], create=False, label=label
                    )
                    try:
                        os.rename(
                            rel_posix.parts[-1],
                            rel_posix.parts[-1],
                            src_dir_fd=bak_sub_fd,
                            dst_dir_fd=dst_sub_fd,
                        )
                    finally:
                        os.close(bak_sub_fd)
                        os.close(dst_sub_fd)
                except OSError as restore_exc:
                    restore_failures.append(f"{rel_posix.as_posix()} ({restore_exc})")
            for dir_parts in reversed(created_dirs):
                try:
                    par_sub_fd = _open_sub_dirfd(
                        target_fd, dir_parts[:-1], create=False, label=label
                    )
                    try:
                        os.rmdir(dir_parts[-1], dir_fd=par_sub_fd)
                    finally:
                        os.close(par_sub_fd)
                except OSError:
                    pass
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(target_fd, prev_mode or 0o700)
                except OSError:
                    pass
            if not restore_failures:
                _rmtree_dirfd(parent_fd, backup_name)
                backup_name = None
                raise
            raise OSError(
                f"{commit_exc}; automatic rollback incomplete — recoverable backups preserved "
                f"in {parent_dir / backup_name}: {', '.join(restore_failures)}"
            ) from commit_exc

        try:
            os.fsync(target_fd)
        except OSError:
            pass
        _rmtree_dirfd(parent_fd, backup_name)
        backup_name = None
        return receipt_doc
    finally:
        if backup_fd is not None:
            os.close(backup_fd)
        if target_fd is not None:
            os.close(target_fd)
        if stage_fd is not None:
            os.close(stage_fd)
        if stage_name and stage_id is not None:
            try:
                cur_stage = os.stat(stage_name, dir_fd=parent_fd, follow_symlinks=False)
                if (cur_stage.st_dev, cur_stage.st_ino) == stage_id:
                    _rmtree_dirfd(parent_fd, stage_name)
            except OSError:
                pass
        os.close(parent_fd)


def _publish_staged_bundle_fallback(
    target_dir: Path,
    normalized_items: Sequence[tuple[PurePosixPath, str, int]],
    *,
    receipt_filename: str,
    build_receipt: Callable[[list[dict[str, Any]]], tuple[dict[str, Any], str]],
    validate_artifact: Callable[[PurePosixPath, str], str | None] | None,
    stage_prefix: str,
    backup_prefix: str,
    max_file_bytes: int,
    limit_name: str,
    label: str,
) -> dict[str, Any]:
    parent_dir = target_dir.parent if str(target_dir.parent) != "" else Path(".")
    reject_symlink_path(target_dir, label=label)
    parent_dir.mkdir(parents=True, exist_ok=True)
    reject_symlink_path(target_dir, label=label)

    stage_dir = ensure_private_dir(Path(tempfile.mkdtemp(prefix=stage_prefix, dir=str(parent_dir))))
    try:
        receipt_artifacts: list[dict[str, Any]] = []
        for rel_posix, content, file_mode in normalized_items:
            staged_path = stage_dir.joinpath(*rel_posix.parts)
            for parent in reversed(staged_path.parents):
                if parent == stage_dir or stage_dir not in parent.parents and parent != stage_dir:
                    continue
                ensure_private_dir(parent, root=stage_dir)
            if staged_path.parent != stage_dir:
                ensure_private_dir(staged_path.parent, root=stage_dir)
                curr = staged_path.parent
                while curr != stage_dir and stage_dir in curr.parents:
                    ensure_private_dir(curr, root=stage_dir)
                    curr = curr.parent
            _write_staged_file(staged_path, content, mode=file_mode)
            detected_schema = (
                validate_artifact(rel_posix, content) if validate_artifact is not None else None
            )
            raw_bytes = read_bytes_limited(
                staged_path,
                max_bytes=max_file_bytes,
                label=f"staged artifact {rel_posix.as_posix()}",
                limit_name=limit_name,
            )
            receipt_artifacts.append(
                {
                    "path": rel_posix.as_posix(),
                    "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                    "bytes": len(raw_bytes),
                    "schema": detected_schema,
                    "mode": f"{file_mode:04o}",
                }
            )

        receipt_doc, receipt_text = build_receipt(receipt_artifacts)
        _write_staged_file(stage_dir / receipt_filename, receipt_text, mode=0o600)

        reject_symlink_path(target_dir, check_children=True, label=label)
        if not target_dir.exists():
            ensure_private_dir(stage_dir)
            os.replace(stage_dir, target_dir)
            ensure_private_dir(target_dir)
            return receipt_doc

        backup_dir = ensure_private_dir(
            Path(tempfile.mkdtemp(prefix=backup_prefix, dir=str(parent_dir)))
        )
        prev_mode = stat.S_IMODE(target_dir.lstat().st_mode)
        ensure_private_dir(target_dir)

        backed_up: list[tuple[Path, Path]] = []
        created_files: list[Path] = []
        created_dirs: list[Path] = []
        commit_order: list[PurePosixPath] = [item[0] for item in normalized_items]
        commit_order.append(PurePosixPath(receipt_filename))

        try:
            for rel_posix in commit_order:
                src_file = stage_dir.joinpath(*rel_posix.parts)
                dst_file = target_dir.joinpath(*rel_posix.parts)
                if dst_file.parent != target_dir:
                    missing_parents: list[Path] = []
                    probe = dst_file.parent
                    while probe != target_dir:
                        if probe.is_symlink():
                            raise ValueError(f"refusing symlink inside {label} directory: {probe}")
                        if not probe.exists():
                            missing_parents.append(probe)
                        probe = probe.parent
                    for new_dir in reversed(missing_parents):
                        new_dir.mkdir(mode=0o700)
                        ensure_private_dir(new_dir, root=target_dir)
                        created_dirs.append(new_dir)
                if dst_file.is_symlink():
                    raise ValueError(f"refusing symlink inside {label} directory: {dst_file}")
                if dst_file.exists():
                    if dst_file.is_dir():
                        raise ValueError(
                            f"cannot overwrite directory with {label} file: {dst_file}"
                        )
                    bak_file = backup_dir.joinpath(*rel_posix.parts)
                    bak_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    os.replace(dst_file, bak_file)
                    backed_up.append((dst_file, bak_file))
                else:
                    created_files.append(dst_file)
                os.replace(src_file, dst_file)
        except BaseException as commit_exc:
            for new_file in reversed(created_files):
                try:
                    new_file.unlink(missing_ok=True)
                except OSError:
                    pass
            restore_failures: list[str] = []
            for dst_file, bak_file in reversed(backed_up):
                try:
                    if bak_file.exists():
                        os.replace(bak_file, dst_file)
                except OSError as restore_exc:
                    restore_failures.append(f"{dst_file} (backup: {bak_file}: {restore_exc})")
            for new_dir in reversed(created_dirs):
                try:
                    new_dir.rmdir()
                except OSError:
                    pass
            try:
                target_dir.chmod(prev_mode or 0o700)
            except OSError:
                pass
            if not restore_failures:
                shutil.rmtree(backup_dir, ignore_errors=True)
                raise
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise OSError(
                f"{commit_exc}; automatic rollback incomplete — recoverable backups preserved "
                f"in {backup_dir}: {', '.join(restore_failures)}"
            ) from commit_exc

        shutil.rmtree(backup_dir, ignore_errors=True)
        shutil.rmtree(stage_dir, ignore_errors=True)
        ensure_private_dir(target_dir)
        return receipt_doc
    except BaseException:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def publish_staged_bundle(
    target_dir: Path,
    normalized_items: Sequence[tuple[PurePosixPath, str, int]],
    *,
    receipt_filename: str,
    build_receipt: Callable[[list[dict[str, Any]]], tuple[dict[str, Any], str]],
    validate_artifact: Callable[[PurePosixPath, str], str | None] | None = None,
    stage_prefix: str = ".km-migrate-stage-",
    backup_prefix: str = ".km-migrate-backup-",
    max_file_bytes: int = 10 * 1024 * 1024,
    limit_name: str = "KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
    label: str = "migration output",
) -> dict[str, Any]:
    """Stage, validate, and atomically publish a bundle + 0o600 receipt without chmod'ing parents."""
    checked_target = reject_symlink_path(target_dir, check_children=True, label=label)
    if not normalized_items:
        raise ValueError(f"cannot publish an empty {label} bundle")
    if (
        not receipt_filename
        or "/" in receipt_filename
        or "\\" in receipt_filename
        or receipt_filename in {".", ".."}
        or "\x00" in receipt_filename
    ):
        raise ValueError(f"invalid receipt filename: {receipt_filename!r}")
    if (
        isinstance(max_file_bytes, bool)
        or not isinstance(max_file_bytes, int)
        or max_file_bytes <= 0
    ):
        raise ValueError(f"{limit_name} must be a positive integer")
    for _rel_posix, _content, file_mode in normalized_items:
        _validate_mode(
            file_mode,
            label=label,
            is_dir=False,
            allow_executable=bool(file_mode & 0o111),
        )
    if (
        _SUPPORTS_DIR_FD
        and bool(getattr(os, "O_DIRECTORY", 0))
        and bool(getattr(os, "O_NOFOLLOW", 0))
    ):
        return _publish_staged_bundle_dirfd(
            checked_target,
            normalized_items,
            receipt_filename=receipt_filename,
            build_receipt=build_receipt,
            validate_artifact=validate_artifact,
            stage_prefix=stage_prefix,
            backup_prefix=backup_prefix,
            max_file_bytes=max_file_bytes,
            limit_name=limit_name,
            label=label,
        )
    return _publish_staged_bundle_fallback(
        checked_target,
        normalized_items,
        receipt_filename=receipt_filename,
        build_receipt=build_receipt,
        validate_artifact=validate_artifact,
        stage_prefix=stage_prefix,
        backup_prefix=backup_prefix,
        max_file_bytes=max_file_bytes,
        limit_name=limit_name,
        label=label,
    )


def assert_path_matches_root(
    root: TypedRoot,
    dir_path: str | os.PathLike[str],
    *,
    label: str = "workspace",
) -> None:
    """Verify *dir_path* on disk still resolves (no-follow) to *root*'s pinned directory inode."""
    checked = _require_root(root)
    pinned_st = os.fstat(checked._pinned_fd())
    try:
        path_st = os.stat(dir_path, follow_symlinks=False)
    except OSError as exc:
        raise ValueError(f"{label} directory identity unavailable: {exc}") from exc
    if not stat.S_ISDIR(path_st.st_mode) or (path_st.st_dev, path_st.st_ino) != (
        pinned_st.st_dev,
        pinned_st.st_ino,
    ):
        raise ValueError(f"{label} directory identity changed")


def assert_path_matches_entry(
    root: TypedRoot,
    rel_path: str | os.PathLike[str],
    external_path: str | os.PathLike[str],
    *,
    expected_stat: os.stat_result | None = None,
    label: str = "manifest",
) -> None:
    """Verify *external_path* (no-follow) still matches *rel_path* inside *root*'s pinned inode."""
    checked = _require_root(root)
    rel = checked._validate_rel(rel_path, check_repo_policy=False)
    if not rel.parts:
        raise ValueError(f"{label} path must name a file, not the root directory")
    pinned_st = expected_stat
    if pinned_st is None:
        parent_fd = _walk_dirfd(checked, rel.parts[:-1], create=False, label=label)
        try:
            pinned_st = os.stat(rel.parts[-1], dir_fd=parent_fd, follow_symlinks=False)
        except OSError as exc:
            raise ValueError(f"{label} pinned entry unavailable: {exc}") from exc
        finally:
            os.close(parent_fd)
    try:
        ext_st = os.stat(external_path, follow_symlinks=False)
    except OSError as exc:
        raise ValueError(f"{label} path identity unavailable: {exc}") from exc
    if not stat.S_ISREG(pinned_st.st_mode) or not stat.S_ISREG(ext_st.st_mode):
        raise ValueError(f"{label} target must remain a regular file")
    if (ext_st.st_dev, ext_st.st_ino) != (pinned_st.st_dev, pinned_st.st_ino):
        raise ValueError(f"{label} file identity changed")


def _validate_private_state_stat(st: os.stat_result, target: Path, *, label: str) -> None:
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"{label} directory must not be a symlink: {target}")
    if not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"{label} path is not a directory: {target}")
    if os.name == "posix":
        if st.st_uid != os.getuid():
            raise PermissionError(f"{label} directory is not owned by current user: {target}")
        if (st.st_mode & 0o022) != 0:
            raise PermissionError(
                f"{label} directory must not be group or world writable "
                f"(mode {oct(stat.S_IMODE(st.st_mode))}): {target}"
            )


def _private_state_check_targets(raw: Path, base: Path | None) -> list[Path]:
    targets: list[Path] = []
    if base is not None:
        base_norm = Path(os.path.normpath(os.fspath(base)))
        raw_norm = Path(os.path.normpath(os.fspath(raw)))
        try:
            rel = raw_norm.relative_to(base_norm)
        except ValueError as exc:
            raise PermissionError(
                f"operator state directory escapes base directory: {raw}"
            ) from exc
        if ".." in rel.parts:
            raise PermissionError(f"operator state directory contains '..': {raw}")
        cur = base_norm
        targets.append(cur)
        for part in rel.parts:
            if part in {"", "."}:
                continue
            cur = cur / part
            targets.append(cur)
    else:
        targets.append(Path(os.path.normpath(os.fspath(raw))))
    return targets


def _check_existing_private_state_targets(targets: list[Path], *, label: str) -> None:
    for candidate in targets:
        if is_symlink_or_junction(candidate):
            raise PermissionError(f"{label} directory must not be a symlink: {candidate}")
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            continue
        _validate_private_state_stat(st, candidate, label=label)


def validate_private_state_dir(
    path: str | os.PathLike[str],
    *,
    base_dir: str | os.PathLike[str] | None = None,
    label: str = "operator state",
) -> bool:
    """Validate an existing private state directory hierarchy without creating it.

    Returns ``True`` if *path* exists and passed ownership/mode/symlink checks,
    or ``False`` if *path* does not exist yet (any existing checked parent is still
    validated and fails closed with :class:`PermissionError`).
    """
    raw_str = os.fspath(path)
    if "\x00" in raw_str:
        raise ValueError(f"{label} path contains a NUL byte")
    raw = Path(raw_str).expanduser()
    if not raw.is_absolute():
        raw = raw.absolute()
    base: Path | None = None
    if base_dir is not None:
        base_str = os.fspath(base_dir)
        if "\x00" in base_str:
            raise ValueError(f"{label} base path contains a NUL byte")
        base = Path(base_str).expanduser()
        if not base.is_absolute():
            base = base.absolute()
    targets = _private_state_check_targets(raw, base)
    _check_existing_private_state_targets(targets, label=label)
    try:
        os.lstat(targets[-1])
    except FileNotFoundError:
        return False
    return True


def open_private_state_root(
    path: str | os.PathLike[str],
    *,
    base_dir: str | os.PathLike[str] | None = None,
    label: str = "operator state",
) -> OperatorOutputRoot:
    """Open (creating missing dirs with ``0o700``) and fail-closed verify a private state root.

    Rejects symlinks/junctions, non-directories, foreign ownership, and
    group/world-writable permissions on *base_dir*, any intermediate directory
    below it, and *path* itself before ``ensure_private_dir`` can tighten modes.
    """
    raw_str = os.fspath(path)
    if "\x00" in raw_str:
        raise ValueError(f"{label} path contains a NUL byte")
    raw = Path(raw_str).expanduser()
    if not raw.is_absolute():
        raw = raw.absolute()
    base: Path | None = None
    if base_dir is not None:
        base_str = os.fspath(base_dir)
        if "\x00" in base_str:
            raise ValueError(f"{label} base path contains a NUL byte")
        base = Path(base_str).expanduser()
        if not base.is_absolute():
            base = base.absolute()
    targets = _private_state_check_targets(raw, base)
    _check_existing_private_state_targets(targets, label=label)
    # Create missing directories explicitly with 0o700 so umask cannot leave
    # group/world-writable permissions on base_dir or leaf directories.
    first_parent = targets[0].parent
    if not first_parent.exists():
        first_parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    for target in targets:
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            os.mkdir(target, 0o700)
            if os.name == "posix":
                os.chmod(target, 0o700)
        else:
            _validate_private_state_stat(st, target, label=label)
    try:
        root = OperatorOutputRoot(targets[-1], label=label)
    except ValueError as exc:
        if "symlink" in str(exc).lower() or "junction" in str(exc).lower():
            raise PermissionError(str(exc)) from exc
        raise
    try:
        _check_existing_private_state_targets(targets, label=label)
        if os.name == "posix":
            pinned_st = os.fstat(root._pinned_fd())
        else:
            pinned_st = os.lstat(targets[-1])
        _validate_private_state_stat(pinned_st, targets[-1], label=label)
    except BaseException:
        root.close()
        raise
    return root


def open_audit_sink_root(
    parent: str | os.PathLike[str],
    *,
    label: str = "audit sink parent",
    supports_dir_fd: bool | None = None,
) -> WorkspaceRoot:
    """Open or create (``0o700``) an audit sink parent directory without following symlinks.

    Walks every ancestor from the filesystem root, rejects untrusted owners and
    non-sticky group/world-writable directories (allowing sticky shared roots such
    as ``/tmp``), and refuses any symlink or junction segment (except canonical
    macOS ``/var``, ``/tmp``, and ``/etc`` aliases).
    """
    raw_str = os.fspath(parent)
    if "\x00" in raw_str:
        raise ValueError(f"{label} path contains a NUL byte")
    raw = Path(raw_str).expanduser()
    if ".." in raw.parts:
        raise ValueError(f"{label} path must not contain '..' segments")
    if not raw.is_absolute():
        raw = Path.cwd() / raw

    use_dir_fd = _SUPPORTS_DIR_FD if supports_dir_fd is None else bool(supports_dir_fd)
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    if use_dir_fd and o_dir and o_nofollow:
        canonical, dir_fd = open_dir_fd_no_follow(
            raw,
            dir_flags=_dir_flags(),
            o_nofollow=o_nofollow,
            label=label,
            require_trusted_ancestors=True,
            create_missing=True,
            create_mode=0o700,
        )
    else:
        checked_parts = [part for part in raw.parts if part != "."]
        if not checked_parts:
            raise ValueError(f"{label} path is invalid")
        cur = Path(checked_parts[0])
        for part in checked_parts[1:]:
            cur = cur / part
            if is_canonical_os_root_alias(cur):
                continue
            if is_symlink_or_junction(cur):
                raise ValueError(f"{label} path must not traverse symlink or junction: {cur}")
            try:
                st = os.lstat(cur)
            except FileNotFoundError:
                continue
            _assert_trusted_dir_owner_and_mode(
                st,
                label=f"{label} ancestor: {cur}",
                allow_sticky_shared=True,
            )
        cur = Path(checked_parts[0])
        for part in checked_parts[1:]:
            cur = cur / part
            if is_canonical_os_root_alias(cur):
                continue
            try:
                st = os.lstat(cur)
            except FileNotFoundError:
                os.mkdir(cur, 0o700)
                if os.name == "posix":
                    os.chmod(cur, 0o700)
                st = os.lstat(cur)
            if is_symlink_or_junction(cur) or not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"{label} path must not traverse symlink or junction: {cur}")
            _assert_trusted_dir_owner_and_mode(
                st,
                label=f"{label} ancestor: {cur}",
                allow_sticky_shared=True,
            )
        canonical, dir_fd = open_dir_fd_no_follow(
            raw,
            dir_flags=_dir_flags(),
            o_nofollow=o_nofollow,
            label=label,
            require_trusted_ancestors=True,
        )

    root = object.__new__(WorkspaceRoot)
    object.__setattr__(root, "label", label)
    try:
        root._pin_fd(canonical, dir_fd)
    except BaseException:
        os.close(dir_fd)
        raise
    return root


def read_text_with_root(
    path: str | os.PathLike[str],
    root: TypedRoot,
    *,
    max_bytes: int = _DEFAULT_MAX_READ_BYTES,
    label: str = "file",
    limit_name: str = "MAX_READ_BYTES",
    encoding: str = "utf-8",
) -> str:
    """Convenience alias mirroring ``(path, root)`` argument order."""
    return read_text(
        root,
        path,
        max_bytes=max_bytes,
        label=label,
        limit_name=limit_name,
        encoding=encoding,
    )


__all__ = [
    "OperatorOutputRoot",
    "PrivateTempRoot",
    "ResourceLimitError",
    "TypedRoot",
    "WorkspaceRoot",
    "assert_path_matches_entry",
    "assert_path_matches_root",
    "assert_regular_or_missing_no_follow",
    "chmod_regular_no_follow",
    "exists",
    "iter_regular_files_no_follow",
    "mkdir",
    "open_audit_sink_root",
    "open_locked_binary",
    "open_private_state_root",
    "open_regular_rw_no_follow",
    "private_temp_root",
    "publish_staged_bundle",
    "read_bytes",
    "read_bytes_with_stat",
    "read_projected_token_file",
    "read_text",
    "read_text_with_root",
    "reject_symlink_path",
    "unlink_if_exists",
    "validate_private_state_dir",
    "write_bytes_atomic",
    "write_text_atomic",
]
