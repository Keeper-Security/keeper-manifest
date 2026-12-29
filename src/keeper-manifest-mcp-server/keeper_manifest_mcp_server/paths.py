"""Shared manifest path guards for MCP tools.

Default-closed behavior fences manifest paths to `KEEPER_MANIFEST_WORKSPACE_ROOT`
when set, otherwise to the current working directory. Set
`KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH=1` to restore the legacy unfenced behavior
when no workspace root is configured.
"""

from __future__ import annotations

import errno
import os
import stat
from collections.abc import Collection, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    open_confined_regular_fd,
    positive_int_env,
    read_text_confined,
    read_text_limited,
)

_WORKSPACE_ROOT_ENV = "KEEPER_MANIFEST_WORKSPACE_ROOT"
_MAX_MANIFEST_BYTES_ENV = "KEEPER_MANIFEST_MCP_MAX_MANIFEST_BYTES"
_DEFAULT_MAX_MANIFEST_BYTES = 1_048_576
_ALLOWED_MANIFEST_SUFFIXES = {".yaml", ".yml", ".json"}


def manifest_max_bytes() -> int:
    """Return configured manifest byte cap for MCP file reads."""
    return positive_int_env(_MAX_MANIFEST_BYTES_ENV, _DEFAULT_MAX_MANIFEST_BYTES)


def workspace_root() -> Path | None:
    """Return the configured workspace, respecting the explicit unfenced opt-out."""
    configured = os.environ.get(_WORKSPACE_ROOT_ENV)
    if configured:
        raw_root = configured
    elif os.environ.get("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "").strip() == "1":
        return None
    else:
        raw_root = os.getcwd()
    try:
        return Path(os.path.realpath(raw_root))
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise ValueError("invalid workspace root") from exc


def _validate_manifest_path_input(
    manifest_path: str | Path,
    *,
    allowed_suffixes: Collection[str] | None = None,
) -> Path:
    if not isinstance(manifest_path, (str, Path)):
        raise ValueError("invalid manifest path")
    path_str = str(manifest_path)
    if not path_str or not path_str.strip():
        raise ValueError("invalid manifest path")
    if len(path_str) > 4096 or any(
        ord(ch) < 32 or ord(ch) == 127 or ch in {"\u0085", "\u2028", "\u2029"} for ch in path_str
    ):
        raise ValueError("invalid manifest path")
    if path_str.endswith(("/", "\\")):
        raise ValueError("manifest path is not a file")
    try:
        raw_path = Path(manifest_path)
    except TypeError as exc:
        raise ValueError("invalid manifest path") from exc
    suffixes = _ALLOWED_MANIFEST_SUFFIXES if allowed_suffixes is None else allowed_suffixes
    if raw_path.suffix.lower() not in suffixes:
        raise ValueError("unsupported manifest suffix")
    return raw_path


def _is_symlink_errno_cause(
    cause: BaseException | None,
    *,
    workspace: Path | None = None,
    candidate_path: Path | None = None,
) -> bool:
    """Return True when an OSError cause represents a symlink refusal.

    Some Linux kernels (for example 4.18) return ``errno.ENOTDIR`` instead of
    ``errno.ELOOP`` when ``O_DIRECTORY | O_NOFOLLOW`` encounters a symlink leaf.
    """
    if not isinstance(cause, OSError):
        return False
    if cause.errno == errno.ELOOP:
        return True
    if cause.errno != errno.ENOTDIR:
        return False
    filename = getattr(cause, "filename", None)
    if filename:
        try:
            if stat.S_ISLNK(os.lstat(filename).st_mode):
                return True
        except OSError:
            pass
    if candidate_path is not None:
        raw_cand = candidate_path
        if not raw_cand.is_absolute() and workspace is not None:
            cur = Path(os.path.abspath(workspace / raw_cand))
        else:
            cur = Path(os.path.abspath(raw_cand))
        ws_abs = Path(os.path.abspath(workspace)) if workspace is not None else None
        ws_real = Path(os.path.realpath(workspace)) if workspace is not None else None
        while True:
            try:
                if stat.S_ISLNK(os.lstat(cur).st_mode):
                    return True
            except OSError:
                pass
            if ws_abs is not None and (cur == ws_abs or (ws_real is not None and cur == ws_real)):
                break
            if cur.parent == cur:
                break
            if ws_abs is not None:
                in_ws = cur.is_relative_to(ws_abs) or (ws_real is not None and cur.is_relative_to(ws_real))
                if not in_ws:
                    break
            cur = cur.parent
    return False


def _translate_confined_error(
    exc: ResourceLimitError,
    *,
    workspace: Path | None = None,
    candidate_path: Path | None = None,
) -> ValueError:
    message = str(exc)
    if "path outside workspace root" in message:
        return ValueError("path outside workspace root")
    if "exceeding " in message or "exceeds " in message:
        return ValueError("manifest too large")
    if "symlink or junction refused" in message:
        return ValueError("manifest unreadable: symlink refused")
    if "non-regular file refused" in message:
        return ValueError("manifest path is not a file")
    cause = exc.__cause__
    if _is_symlink_errno_cause(cause, workspace=workspace, candidate_path=candidate_path):
        return ValueError("manifest unreadable: symlink refused")
    if isinstance(cause, FileNotFoundError):
        return ValueError("File not found")
    if isinstance(cause, (IsADirectoryError, NotADirectoryError)):
        return ValueError("manifest path is not a file")
    return ValueError(message if message.startswith("manifest ") else "manifest unreadable")


def resolve_safe_manifest_path(
    manifest_path: str | Path,
    *,
    allowed_suffixes: Collection[str] | None = None,
) -> Path:
    """Resolve a manifest path under suffix, size, and descriptor-confined workspace fences."""
    raw_path = _validate_manifest_path_input(manifest_path, allowed_suffixes=allowed_suffixes)
    workspace = workspace_root()
    if workspace is not None:
        try:
            canonical_path, file_fd = open_confined_regular_fd(
                workspace,
                raw_path,
                label="manifest",
            )
        except ResourceLimitError as exc:
            raise _translate_confined_error(exc, workspace=workspace, candidate_path=raw_path) from exc
        try:
            size = os.fstat(file_fd).st_size
        except OSError as exc:
            raise ValueError("manifest unreadable") from exc
        finally:
            os.close(file_fd)
        if size > manifest_max_bytes():
            raise ValueError("manifest too large")
        return canonical_path

    try:
        resolved = Path(os.path.realpath(raw_path))
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise ValueError("invalid manifest path") from exc
    suffixes = _ALLOWED_MANIFEST_SUFFIXES if allowed_suffixes is None else allowed_suffixes
    if resolved.suffix.lower() not in suffixes:
        raise ValueError("unsupported manifest suffix")
    if not resolved.exists():
        raise ValueError("File not found")
    if not resolved.is_file():
        raise ValueError("manifest path is not a file")
    try:
        size = resolved.stat().st_size
    except OSError as exc:
        raise ValueError("manifest unreadable") from exc
    if size > manifest_max_bytes():
        raise ValueError("manifest too large")
    return resolved


@dataclass(frozen=True)
class StagedManifest:
    """Immutable private snapshot of a dirfd-verified manifest for CLI child processes."""

    snapshot_path: Path
    snapshot_dir: Path
    source_name: str
    text: str


def scrub_snapshot_path(value: str, snapshot_dir: Path, source_name: str) -> str:
    """Replace any occurrence of the private snapshot directory path with *source_name*."""
    if not value:
        return value
    cleaned = value
    for variant in {str(snapshot_dir), os.path.realpath(snapshot_dir)}:
        if variant:
            cleaned = cleaned.replace(f"{variant}{os.sep}{source_name}", source_name)
            cleaned = cleaned.replace(variant, "<manifest-dir>")
    return cleaned


@contextmanager
def stage_safe_manifest_snapshot(
    manifest_path: str | Path,
    *,
    allowed_suffixes: Collection[str] | None = None,
) -> Iterator[StagedManifest]:
    """Read *manifest_path* via dirfd confinement and stage an immutable 0o600 snapshot.

    The returned ``snapshot_path`` lives inside a private 0o700 temporary directory
    cleaned up on exit so CLI subprocesses never reopen a mutable workspace pathname.
    """
    canonical_path, text = read_safe_manifest_text(
        manifest_path,
        allowed_suffixes=allowed_suffixes,
    )
    safe_name = canonical_path.name
    if (
        not safe_name
        or safe_name in {".", ".."}
        or os.sep in safe_name
        or (os.altsep and os.altsep in safe_name)
        or "\x00" in safe_name
    ):
        raise ValueError("invalid manifest path")

    raw_bytes = text.encode("utf-8")
    from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

    with km_fs.private_temp_root(prefix="km-mcp-snap-") as tmp_root:
        snap_path = km_fs.write_bytes_atomic(
            tmp_root,
            safe_name,
            raw_bytes,
            mode=0o600,
            label="MCP manifest snapshot",
        )
        yield StagedManifest(
            snapshot_path=snap_path,
            snapshot_dir=tmp_root.path,
            source_name=safe_name,
            text=text,
        )


def read_safe_manifest_text(
    manifest_path: str | Path,
    *,
    allowed_suffixes: Collection[str] | None = None,
) -> tuple[Path, str]:
    """Read a confined file through a single dirfd-anchored open under the MCP byte limit."""
    raw_path = _validate_manifest_path_input(manifest_path, allowed_suffixes=allowed_suffixes)
    workspace = workspace_root()
    if workspace is not None:
        try:
            canonical_path, text = read_text_confined(
                workspace,
                raw_path,
                max_bytes=manifest_max_bytes(),
                label="manifest",
                limit_name=_MAX_MANIFEST_BYTES_ENV,
            )
        except ResourceLimitError as exc:
            raise _translate_confined_error(exc, workspace=workspace, candidate_path=raw_path) from exc
        return canonical_path, text

    path = resolve_safe_manifest_path(raw_path, allowed_suffixes=allowed_suffixes)
    text = read_text_limited(
        path,
        max_bytes=manifest_max_bytes(),
        label="manifest",
        limit_name=_MAX_MANIFEST_BYTES_ENV,
    )
    return path, text
