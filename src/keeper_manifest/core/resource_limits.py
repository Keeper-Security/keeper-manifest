"""Shared helpers for bounded external input parsing."""

from __future__ import annotations

import errno
import json
import os
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from keeper_manifest.core.path_guard import (
    _dir_fd_supported,
    is_reparse_point_stat,
    is_symlink_or_junction,
    is_windows_unsafe_path_name,
    open_dir_fd_no_follow,
    open_dir_path_no_follow,
)
from keeper_manifest.core.redact import redact


class ResourceLimitError(ValueError):
    """Raised when external input exceeds a configured resource limit."""


@dataclass(frozen=True)
class CheckedInput:
    """The bounded bytes that a parser actually consumes."""

    raw: bytes

    @classmethod
    def read(cls, path: Path, *, max_bytes: int, label: str, limit_name: str) -> CheckedInput:
        return cls(
            read_bytes_limited(path, max_bytes=max_bytes, label=label, limit_name=limit_name)
        )

    def text(self, encoding: str = "utf-8") -> str:
        return self.raw.decode(encoding)


@dataclass
class InputBudget:
    """Cumulative work for logical inputs in one operation."""

    max_bytes: int
    max_aliases: int
    max_nodes: int = 100_000
    bytes_used: int = 0
    nodes_used: int = 0
    aliases_used: int = 0
    documents_used: int = 0

    def charge(self, checked: CheckedInput, *, nodes: int, aliases: int) -> None:
        self.bytes_used += len(checked.raw)
        self.nodes_used += nodes
        self.aliases_used += aliases
        self.documents_used += 1
        if self.bytes_used > self.max_bytes:
            raise ResourceLimitError(
                f"manifest inputs exceed KEEPER_MANIFEST_MAX_MANIFEST_BYTES={self.max_bytes}"
            )
        if self.nodes_used > self.max_nodes or self.documents_used > self.max_nodes:
            raise ResourceLimitError("manifest inputs exceed the cumulative node/document budget")
        if self.aliases_used > self.max_aliases:
            raise ResourceLimitError(
                f"manifest inputs exceed KEEPER_MANIFEST_MAX_YAML_ALIASES={self.max_aliases}"
            )


def expanded_node_count(value: Any, *, max_nodes: int = 100_000) -> int:
    """Count logical nodes, including each occurrence of a shared subtree."""
    memo: dict[int, int] = {}
    active: set[int] = set()
    stack = [(value, False)]
    while stack:
        current, finished = stack.pop()
        if not isinstance(current, (dict, list)):
            continue
        identity = id(current)
        if identity in memo:
            continue
        children = list(current.values()) if isinstance(current, dict) else current
        if finished:
            weight = 1 + (len(current) if isinstance(current, dict) else 0)
            weight += sum(
                memo[id(item)] if isinstance(item, (dict, list)) else 1 for item in children
            )
            if weight > max_nodes:
                raise ResourceLimitError("structured input exceeds the expanded node budget")
            memo[identity] = weight
            active.remove(identity)
        else:
            if identity in active:
                raise ResourceLimitError("cyclic structured input is not supported")
            active.add(identity)
            stack.append((current, True))
            stack.extend((item, False) for item in children if isinstance(item, (dict, list)))
    return memo.get(id(value), 1)


def positive_int_env(name: str, default: int) -> int:
    """Return a positive integer from ``name`` or ``default``.

    Raises ``ResourceLimitError`` on invalid configuration so callers can
    convert it into their own CLI or integration error type.
    """
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ResourceLimitError(f"{name} must be an integer") from exc
    if value <= 0:
        raise ResourceLimitError(f"{name} must be greater than 0")
    return value


def payload_size_bytes(value: str | bytes | bytearray) -> int:
    """Return UTF-8 byte length for text or raw byte length for bytes."""
    if isinstance(value, str):
        return len(value.encode("utf-8"))
    return len(value)


def ensure_payload_within_limit(
    value: str | bytes | bytearray,
    *,
    max_bytes: int,
    label: str,
    limit_name: str,
) -> None:
    """Reject an in-memory payload above ``max_bytes``.

    Used immediately before JSON/YAML parsing or response decoding when
    the surrounding API has already delivered a complete payload.
    """
    size = payload_size_bytes(value)
    if size > max_bytes:
        raise ResourceLimitError(f"{label} is {size} bytes, exceeding {limit_name}={max_bytes}")


def read_text_limited(
    path: Path,
    *,
    max_bytes: int,
    label: str,
    limit_name: str,
    encoding: str = "utf-8",
) -> str:
    """Read a text file through an open descriptor under a byte cap."""
    return read_bytes_limited(
        path,
        max_bytes=max_bytes,
        label=label,
        limit_name=limit_name,
    ).decode(encoding)


def _read_bytes_limited_fallback(
    path: Path,
    *,
    max_bytes: int,
    label: str,
    limit_name: str,
) -> bytes:
    """Windows / non-dirfd fallback: check every ancestor segment and verify dev/ino."""
    if os.name == "nt":
        for part in path.parts:
            unsafe_reason = is_windows_unsafe_path_name(part)
            if unsafe_reason is not None:
                raise ResourceLimitError(f"{label} unreadable: {unsafe_reason}")
    abs_path = path if path.is_absolute() else Path(os.path.join(os.getcwd(), path))
    anchor = abs_path.parts[0]
    current = Path(anchor)
    for part in abs_path.parts[1:]:
        if part in {"", "."}:
            continue
        if part == "..":
            raise ResourceLimitError(f"{label} unreadable: invalid path segment")
        current = current / part
        if is_symlink_or_junction(current):
            raise ResourceLimitError(f"{label} unreadable: symlink or junction refused")
    try:
        lst = os.lstat(path)
    except OSError as exc:
        raise ResourceLimitError(f"{label} unreadable: {type(exc).__name__}") from exc
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise ResourceLimitError(f"{label} unreadable: non-regular file refused")

    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ResourceLimitError(f"{label} unreadable: symlink or junction refused") from exc
        raise ResourceLimitError(f"{label} unreadable: {type(exc).__name__}") from exc

    return _read_regular_fd_limited(
        fd,
        max_bytes=max_bytes,
        label=label,
        limit_name=limit_name,
        expected_id=(lst.st_dev, lst.st_ino),
    )


def read_bytes_limited(
    path: Path,
    *,
    max_bytes: int,
    label: str,
    limit_name: str,
) -> bytes:
    """Read a regular file through an open descriptor under a byte cap.

    Walks every parent directory component with ``O_DIRECTORY | O_NOFOLLOW`` on
    POSIX (and checks every ancestor component on platforms without ``dir_fd``)
    so symlink parents, leaf symlinks, junctions, directories, FIFOs, and
    devices are rejected without blocking.
    """
    raw_str = os.fspath(path)
    if not raw_str or "\x00" in raw_str or raw_str.endswith(("/", "\\")):
        raise ResourceLimitError(f"{label} unreadable: non-regular file refused")
    if ".." in path.parts:
        raise ResourceLimitError(f"{label} unreadable: invalid path segment")
    leaf = path.name
    if leaf in {"", ".", ".."}:
        raise ResourceLimitError(f"{label} unreadable: non-regular file refused")

    if os.name == "nt":
        for part in path.parts:
            unsafe_reason = is_windows_unsafe_path_name(part)
            if unsafe_reason is not None:
                raise ResourceLimitError(f"{label} unreadable: {unsafe_reason}")

    if (
        os.open not in os.supports_dir_fd
        or getattr(os, "O_DIRECTORY", None) is None
        or getattr(os, "O_NOFOLLOW", None) is None
    ):
        return _read_bytes_limited_fallback(
            path,
            max_bytes=max_bytes,
            label=label,
            limit_name=limit_name,
        )

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    leaf_flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    _parent_canon, parent_fd = _open_dir_fd_no_follow(
        path.parent,
        dir_flags=dir_flags,
        o_nofollow=getattr(os, "O_NOFOLLOW", 0),
        label=label,
    )
    try:
        try:
            fd = os.open(leaf, leaf_flags, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ResourceLimitError(
                    f"{label} unreadable: symlink or junction refused"
                ) from exc
            if os.lstat in os.supports_dir_fd:
                try:
                    if stat.S_ISLNK(os.lstat(leaf, dir_fd=parent_fd).st_mode):
                        raise ResourceLimitError(
                            f"{label} unreadable: symlink or junction refused"
                        ) from exc
                except OSError:
                    pass
            raise ResourceLimitError(f"{label} unreadable: {type(exc).__name__}") from exc
    finally:
        os.close(parent_fd)

    return _read_regular_fd_limited(fd, max_bytes=max_bytes, label=label, limit_name=limit_name)


def _read_regular_fd_limited(
    fd: int,
    *,
    max_bytes: int,
    label: str,
    limit_name: str,
    expected_id: tuple[int, int] | None = None,
) -> bytes:
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ResourceLimitError(f"{label} unreadable: non-regular file refused")
        if expected_id is not None and (fst.st_dev, fst.st_ino) != expected_id:
            raise ResourceLimitError(f"{label} unreadable: file changed during open")
        size = fst.st_size
        if size > max_bytes:
            raise ResourceLimitError(f"{label} is {size} bytes, exceeding {limit_name}={max_bytes}")
        fh = os.fdopen(fd, "rb")
    except ResourceLimitError:
        os.close(fd)
        raise
    except OSError as exc:
        os.close(fd)
        raise ResourceLimitError(f"{label} unreadable: {type(exc).__name__}") from exc

    with fh:
        try:
            data = fh.read(max_bytes + 1)
        except OSError as exc:
            raise ResourceLimitError(f"{label} unreadable: {type(exc).__name__}") from exc
    if len(data) > max_bytes:
        raise ResourceLimitError(f"{label} exceeds {limit_name}={max_bytes}")
    return data


def _relative_parts_under_root(raw_path: Path, root: Path) -> tuple[str, ...]:
    """Return path components of *raw_path* beneath *root* without resolving inside *root*."""
    root_abs = Path(os.path.abspath(root))
    root_real = Path(os.path.realpath(root))
    cand = Path(raw_path)
    if not cand.is_absolute():
        cand = Path(os.path.join(os.getcwd(), cand))
    if ".." in cand.parts:
        raise ResourceLimitError("path outside workspace root")
    for base in (root_abs, root_real):
        try:
            rel = cand.relative_to(base)
            return tuple(part for part in rel.parts if part not in {"", "."})
        except ValueError:
            continue
    # Match OS-level symlinked ancestors of the workspace root itself (e.g. macOS
    # /var -> /private/var) without following any symlink component inside root.
    parts = cand.parts
    for idx in range(1, len(parts)):
        prefix = Path(*parts[:idx])
        try:
            if Path(os.path.realpath(prefix)) == root_real:
                return tuple(part for part in parts[idx:] if part not in {"", "."})
        except OSError:
            break
    raise ResourceLimitError("path outside workspace root")


def _open_dir_fd_no_follow(
    root: Path,
    *,
    dir_flags: int,
    o_nofollow: int,
    label: str,
) -> tuple[Path, int]:
    """Walk *root* from the filesystem anchor using ``O_DIRECTORY | O_NOFOLLOW``.

    Only genuine macOS OS-level symlinks (``/var``, ``/tmp``, ``/etc`` pointing to
    ``/private/<name>``) are translated; any user-controlled symlink at *root* or an
    ancestor fails closed with :class:`ResourceLimitError`.
    """
    try:
        return open_dir_fd_no_follow(
            root,
            dir_flags=dir_flags,
            o_nofollow=o_nofollow,
            label=label,
        )
    except ValueError as exc:
        raise ResourceLimitError(str(exc)) from exc


def open_confined_regular_fd(
    root: Path,
    path: Path,
    *,
    label: str,
) -> tuple[Path, int]:
    """Open *path* strictly beneath *root* using ``dir_fd`` + ``O_NOFOLLOW | O_DIRECTORY``.

    Walks every directory component from the filesystem anchor through *root* and down
    to *path* with ``O_NOFOLLOW | O_DIRECTORY`` so concurrently swapping *root* or any
    ancestor for a symlink fails with ``ELOOP`` (or stays on the original directory inode)
    instead of escaping *root*. Callers own the returned file descriptor and must close it.
    """
    if os.name == "nt":
        for candidate in (root, path):
            unsafe_reason = is_windows_unsafe_path_name(candidate)
            if unsafe_reason is not None:
                raise ResourceLimitError(f"{label} unreadable: {unsafe_reason}")
    raw_str = os.fspath(path)
    if "\x00" in raw_str or raw_str.endswith(("/", "\\")):
        raise ResourceLimitError(f"{label} unreadable: non-regular file refused")

    o_dir = getattr(os, "O_DIRECTORY", None)
    o_nofollow = getattr(os, "O_NOFOLLOW", None)
    if not (_dir_fd_supported() and o_dir is not None and o_nofollow is not None):
        if os.name == "nt":
            rel_parts_win = _relative_parts_under_root(path, root)
            if not rel_parts_win:
                raise ResourceLimitError(f"{label} unreadable: non-regular file refused")
            for part in rel_parts_win:
                unsafe_reason = is_windows_unsafe_path_name(part)
                if unsafe_reason is not None:
                    raise ResourceLimitError(f"{label} unreadable: {unsafe_reason}")
            from keeper_manifest.core.boundaries import _win_ntfs  # noqa: PLC0415

            if _win_ntfs.is_available():
                return _open_confined_regular_fd_win(root, rel_parts_win, label=label)
            return _open_confined_regular_fd_fallback(root, rel_parts_win, label=label)
        raise ResourceLimitError(
            f"{label} unreadable: descriptor-confined open is not supported on this platform"
        )

    rel_parts = _relative_parts_under_root(path, root)
    if not rel_parts:
        raise ResourceLimitError(f"{label} unreadable: non-regular file refused")

    dir_flags = os.O_RDONLY | o_dir | getattr(os, "O_CLOEXEC", 0)
    leaf_flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | o_nofollow
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    root_real, cur_fd = _open_dir_fd_no_follow(
        root, dir_flags=dir_flags, o_nofollow=o_nofollow, label=label
    )

    file_fd = -1
    try:
        for segment in rel_parts[:-1]:
            if segment in {"", ".", ".."}:
                raise ResourceLimitError(f"{label} unreadable: invalid path segment")
            try:
                next_fd = os.open(segment, dir_flags | o_nofollow, dir_fd=cur_fd)
            except OSError as exc:
                if os.lstat in os.supports_dir_fd:
                    try:
                        if stat.S_ISLNK(os.lstat(segment, dir_fd=cur_fd).st_mode):
                            raise ResourceLimitError(
                                f"{label} unreadable: symlink or junction refused"
                            ) from exc
                    except OSError:
                        pass
                raise ResourceLimitError(f"{label} unreadable: {type(exc).__name__}") from exc
            os.close(cur_fd)
            cur_fd = next_fd
        leaf = rel_parts[-1]
        if leaf in {"", ".", ".."}:
            raise ResourceLimitError(f"{label} unreadable: invalid path segment")
        try:
            file_fd = os.open(leaf, leaf_flags, dir_fd=cur_fd)
        except OSError as exc:
            if os.lstat in os.supports_dir_fd:
                try:
                    if stat.S_ISLNK(os.lstat(leaf, dir_fd=cur_fd).st_mode):
                        raise ResourceLimitError(
                            f"{label} unreadable: symlink or junction refused"
                        ) from exc
                except OSError:
                    pass
            raise ResourceLimitError(f"{label} unreadable: {type(exc).__name__}") from exc
    finally:
        os.close(cur_fd)

    try:
        fst = os.fstat(file_fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ResourceLimitError(f"{label} unreadable: non-regular file refused")
    except BaseException:
        os.close(file_fd)
        raise
    return root_real.joinpath(*rel_parts), file_fd


def _open_confined_regular_fd_win(
    root: Path,
    rel_parts: tuple[str, ...],
    *,
    label: str,
) -> tuple[Path, int]:
    """Windows NT handle-relative confined open using ``ntdll.NtCreateFile``."""
    from keeper_manifest.core.boundaries import _win_ntfs  # noqa: PLC0415

    try:
        root_real, root_handle, _root_st = _win_ntfs.open_dir_handle_no_follow(root, label=label)
    except (ValueError, OSError) as exc:
        raise ResourceLimitError(str(exc)) from exc
    try:
        parent_handle = _win_ntfs.walk_dir_handle(
            root_handle, rel_parts[:-1], create=False, label=label
        )
        try:
            file_fd, _fst = _win_ntfs.open_child_read_fd(
                parent_handle, rel_parts[-1], reject_hardlinks=False, label=label
            )
        finally:
            _win_ntfs.close_handle(parent_handle)
    except ResourceLimitError:
        raise
    except (ValueError, OSError) as exc:
        raise ResourceLimitError(f"{label} unreadable: {exc}") from exc
    finally:
        _win_ntfs.close_handle(root_handle)
    return root_real.joinpath(*rel_parts), file_fd


def _open_confined_regular_fd_fallback(
    root: Path,
    rel_parts: tuple[str, ...],
    *,
    label: str,
) -> tuple[Path, int]:
    """Non-``dir_fd`` confined open verifying every segment against symlinks/junctions."""
    try:
        root_real, _root_st = open_dir_path_no_follow(root, label=label)
    except ValueError as exc:
        raise ResourceLimitError(str(exc)) from exc
    root_resolved = Path(os.path.realpath(root_real))
    cur = root_real
    for segment in rel_parts[:-1]:
        if segment in {"", ".", ".."}:
            raise ResourceLimitError(f"{label} unreadable: invalid path segment")
        cur = cur / segment
        try:
            seg_st = os.lstat(cur)
        except OSError as exc:
            raise ResourceLimitError(f"{label} unreadable: {type(exc).__name__}") from exc
        if is_reparse_point_stat(seg_st) or is_symlink_or_junction(cur):
            raise ResourceLimitError(f"{label} unreadable: symlink or junction refused")
        if not stat.S_ISDIR(seg_st.st_mode):
            raise ResourceLimitError(f"{label} unreadable: non-directory segment refused")
    leaf = rel_parts[-1]
    if leaf in {"", ".", ".."}:
        raise ResourceLimitError(f"{label} unreadable: invalid path segment")
    target = cur / leaf
    try:
        leaf_st = os.lstat(target)
    except OSError as exc:
        raise ResourceLimitError(f"{label} unreadable: {type(exc).__name__}") from exc
    if is_reparse_point_stat(leaf_st) or is_symlink_or_junction(target):
        raise ResourceLimitError(f"{label} unreadable: symlink or junction refused")
    if not stat.S_ISREG(leaf_st.st_mode):
        raise ResourceLimitError(f"{label} unreadable: non-regular file refused")
    try:
        resolved_target = Path(os.path.realpath(target))
    except OSError as exc:
        raise ResourceLimitError(f"{label} unreadable: {type(exc).__name__}") from exc
    if not resolved_target.is_relative_to(root_resolved):
        raise ResourceLimitError("path outside workspace root")

    leaf_flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        file_fd = os.open(target, leaf_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ResourceLimitError(f"{label} unreadable: symlink or junction refused") from exc
        raise ResourceLimitError(f"{label} unreadable: {type(exc).__name__}") from exc
    try:
        fst = os.fstat(file_fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ResourceLimitError(f"{label} unreadable: non-regular file refused")
        if (fst.st_dev, fst.st_ino) != (leaf_st.st_dev, leaf_st.st_ino):
            raise ResourceLimitError(f"{label} unreadable: file changed during open")
    except BaseException:
        os.close(file_fd)
        raise
    return root_real.joinpath(*rel_parts), file_fd


def read_bytes_confined(
    root: Path,
    path: Path,
    *,
    max_bytes: int,
    label: str,
    limit_name: str,
) -> tuple[Path, bytes]:
    """Read a regular file strictly beneath *root* via descriptor-confined traversal."""
    canonical_path, file_fd = open_confined_regular_fd(root, path, label=label)
    data = _read_regular_fd_limited(
        file_fd,
        max_bytes=max_bytes,
        label=label,
        limit_name=limit_name,
    )
    return canonical_path, data


def read_text_confined(
    root: Path,
    path: Path,
    *,
    max_bytes: int,
    label: str,
    limit_name: str,
    encoding: str = "utf-8",
) -> tuple[Path, str]:
    """Read a UTF-8 text file strictly beneath *root* via descriptor-confined traversal."""
    canonical_path, data = read_bytes_confined(
        root,
        path,
        max_bytes=max_bytes,
        label=label,
        limit_name=limit_name,
    )
    return canonical_path, data.decode(encoding)


def structural_depth(value: Any, _seen: set[int] | None = None) -> int:
    """Return nesting depth without recursively expanding shared YAML aliases.

    YAML aliases can create both cycles and very wide shared graphs.  The
    previous recursive implementation could revisit the same object through
    every parent and exhaust the Python call stack before the configured depth
    limit was reached. Memoized subtree depths and an explicit work budget keep
    the longest path accurate without repeatedly expanding shared nodes.
    """
    memo = dict.fromkeys(_seen or (), 0)
    active: set[int] = set()
    stack: list[tuple[Any, bool]] = [(value, False)]

    def is_container(item: Any) -> bool:
        return isinstance(item, Mapping) or (
            isinstance(item, Sequence) and not isinstance(item, (str, bytes, bytearray))
        )

    while stack:
        current, finished = stack.pop()
        if not is_container(current) or id(current) in memo:
            continue
        identity = id(current)
        children = current.values() if isinstance(current, Mapping) else current
        if finished:
            memo[identity] = 1 + max(
                (memo[id(item)] for item in children if is_container(item)), default=0
            )
            active.remove(identity)
            if _seen is not None:
                _seen.add(identity)
            continue
        if identity in active:
            raise ResourceLimitError("cyclic structured input is not supported")
        active.add(identity)
        if len(active) + len(memo) > 100_000:
            raise ResourceLimitError("structured input exceeds the structural traversal limit")
        stack.append((current, True))
        stack.extend((item, False) for item in children if is_container(item))
    return memo.get(id(value), 0)


def serialized_nesting_depth(raw: str | bytes | bytearray) -> int:
    """Estimate JSON delimiter nesting before invoking the JSON decoder."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else raw
    depth = maximum = 0
    escaped = False
    in_string = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            maximum = max(maximum, depth)
        elif char in "]}":
            depth = max(0, depth - 1)
    return maximum


def validate_structural_depth(
    value: Any,
    *,
    max_depth: int,
    label: str,
    limit_name: str,
) -> None:
    """Reject JSON-like values nested deeper than ``max_depth``."""
    depth = structural_depth(value)
    if depth > max_depth:
        raise ResourceLimitError(f"{label} depth {depth} exceeds {limit_name}={max_depth}")


def json_loads_limited(
    raw: str | bytes | bytearray,
    *,
    max_bytes: int,
    max_depth: int,
    label: str,
    byte_limit_name: str,
    depth_limit_name: str,
) -> Any:
    """Parse JSON after byte and structural-depth checks."""
    ensure_payload_within_limit(
        raw,
        max_bytes=max_bytes,
        label=label,
        limit_name=byte_limit_name,
    )
    if serialized_nesting_depth(raw) > max_depth:
        raise ResourceLimitError(f"{label} exceeds {depth_limit_name}={max_depth}")
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ResourceLimitError(f"{label} JSON parse failed: {redact(str(exc))}") from exc
    validate_structural_depth(
        parsed,
        max_depth=max_depth,
        label=label,
        limit_name=depth_limit_name,
    )
    return parsed


def yaml_safe_load_unique(raw: str | bytes) -> Any:
    """``yaml.safe_load`` that rejects duplicate mapping keys.

    Keys are checked on the composed node graph, before ``<<`` merges are
    flattened, so overriding a merged key stays valid YAML.
    """
    import yaml

    loader = yaml.SafeLoader(raw)
    try:
        root = loader.get_single_node()
        if root is None:
            return None
        pending: list[Any] = [root]
        visited: set[int] = set()
        while pending:
            node = pending.pop()
            if id(node) in visited:
                continue
            visited.add(id(node))
            if isinstance(node, yaml.MappingNode):
                keys: set[tuple[str, str]] = set()
                for key_node, value_node in node.value:
                    if isinstance(key_node, yaml.ScalarNode):
                        key = (key_node.tag, key_node.value)
                        if key in keys:
                            raise yaml.constructor.ConstructorError(
                                "while constructing a mapping",
                                node.start_mark,
                                f"found duplicate key {key_node.value!r}",
                                key_node.start_mark,
                            )
                        keys.add(key)
                    pending.extend((key_node, value_node))
            elif isinstance(node, yaml.SequenceNode):
                pending.extend(node.value)
        return loader.construct_document(root)
    finally:
        loader.dispose()


def yaml_loads_limited(
    raw: str | bytes | bytearray,
    *,
    max_bytes: int,
    max_depth: int,
    label: str,
    byte_limit_name: str,
    depth_limit_name: str,
) -> Any:
    """Parse YAML after byte, alias, structural-depth, and duplicate-key checks."""
    import yaml

    ensure_payload_within_limit(
        raw,
        max_bytes=max_bytes,
        label=label,
        limit_name=byte_limit_name,
    )
    yaml_raw: str | bytes = bytes(raw) if isinstance(raw, bytearray) else raw
    try:
        check_yaml_alias_budget(yaml_raw, max_depth=max_depth)
        parsed = yaml_safe_load_unique(yaml_raw)
    except (yaml.YAMLError, RecursionError) as exc:
        raise ResourceLimitError(f"{label} YAML parse failed: {redact(str(exc))}") from exc
    validate_structural_depth(
        parsed,
        max_depth=max_depth,
        label=label,
        limit_name=depth_limit_name,
    )
    return parsed


def check_yaml_alias_budget(
    raw: str | bytes, *, max_depth: int = 64, max_nodes: int = 100_000
) -> None:
    """Bound the expanded alias graph before constructors or serializers visit it.

    SafeLoader preserves shared references, but downstream JSON serialization
    and model validation can repeatedly expand them. Event weights account for
    that work without actually allocating the expanded graph.
    """
    import yaml

    anchors: dict[str, tuple[int, int]] = {}
    active: set[str] = set()
    stack: list[tuple[str | None, int, int]] = []
    total = 0
    events = 0

    def add(weight: int, depth: int) -> None:
        nonlocal total
        if stack:
            anchor, previous, previous_depth = stack[-1]
            expanded_depth = max(previous_depth, depth + 1)
            stack[-1] = (anchor, previous + weight, expanded_depth)
            if expanded_depth + len(stack) - 1 > max_depth:
                raise ResourceLimitError("YAML alias expansion exceeds the nesting depth limit")
            if previous + weight > max_nodes:
                raise ResourceLimitError("YAML alias expansion exceeds the node budget")
        else:
            total += weight
            if total > max_nodes:
                raise ResourceLimitError("YAML exceeds the node budget")

    try:
        for event in yaml.parse(raw):
            events += 1
            if events > max_nodes * 2:
                raise ResourceLimitError("YAML exceeds the parser event budget")
            if isinstance(event, yaml.events.DocumentStartEvent):
                anchors.clear()
            elif isinstance(event, (yaml.events.SequenceStartEvent, yaml.events.MappingStartEvent)):
                if event.anchor:
                    active.add(event.anchor)
                stack.append((event.anchor, 1, 1))
                if len(stack) > max_depth:
                    raise ResourceLimitError("YAML exceeds the nesting depth limit")
            elif isinstance(event, (yaml.events.SequenceEndEvent, yaml.events.MappingEndEvent)):
                anchor, weight, depth = stack.pop()
                if anchor:
                    active.discard(anchor)
                    anchors[anchor] = (weight, depth)
                add(weight, depth)
            elif isinstance(event, yaml.events.ScalarEvent):
                if event.anchor:
                    anchors[event.anchor] = (1, 0)
                add(1, 0)
            elif isinstance(event, yaml.events.AliasEvent):
                if event.anchor in active:
                    raise ResourceLimitError("cyclic YAML aliases are not supported")
                add(*anchors.get(event.anchor, (1, 0)))
    except RecursionError as exc:
        raise ResourceLimitError("YAML exceeds the parser nesting limit") from exc


def read_json_file_limited(
    path: Path,
    *,
    max_bytes: int,
    max_depth: int,
    label: str,
    byte_limit_name: str,
    depth_limit_name: str,
    encoding: str = "utf-8",
) -> Any:
    """Read and parse a JSON file under byte and depth caps."""
    raw = read_text_limited(
        path,
        max_bytes=max_bytes,
        label=label,
        limit_name=byte_limit_name,
        encoding=encoding,
    )
    return json_loads_limited(
        raw,
        max_bytes=max_bytes,
        max_depth=max_depth,
        label=label,
        byte_limit_name=byte_limit_name,
        depth_limit_name=depth_limit_name,
    )


def read_yaml_file_limited(
    path: Path,
    *,
    max_bytes: int,
    max_depth: int,
    label: str,
    byte_limit_name: str,
    depth_limit_name: str,
    encoding: str = "utf-8",
) -> Any:
    """Read and parse a YAML file under byte and depth caps."""
    raw = read_text_limited(
        path,
        max_bytes=max_bytes,
        label=label,
        limit_name=byte_limit_name,
        encoding=encoding,
    )
    return yaml_loads_limited(
        raw,
        max_bytes=max_bytes,
        max_depth=max_depth,
        label=label,
        byte_limit_name=byte_limit_name,
        depth_limit_name=depth_limit_name,
    )
