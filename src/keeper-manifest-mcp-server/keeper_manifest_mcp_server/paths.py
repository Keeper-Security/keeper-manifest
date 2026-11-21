"""Shared manifest path guards for MCP tools.

Default-closed behavior fences manifest paths to `KEEPER_MANIFEST_WORKSPACE_ROOT`
when set, otherwise to the current working directory. Set
`KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH=1` to restore the legacy unfenced behavior
when no workspace root is configured.
"""

from __future__ import annotations

import os
from collections.abc import Collection
from pathlib import Path

from keeper_manifest.core.resource_limits import positive_int_env, read_text_limited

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


def resolve_safe_manifest_path(
    manifest_path: str | Path,
    *,
    allowed_suffixes: Collection[str] | None = None,
) -> Path:
    """Resolve a manifest path under suffix, size, and optional workspace fences."""
    if not isinstance(manifest_path, (str, Path)):
        raise ValueError("invalid manifest path")
    path_str = str(manifest_path)
    if not path_str or not path_str.strip():
        raise ValueError("invalid manifest path")
    if len(path_str) > 4096 or any(
        ord(ch) < 32 or ord(ch) == 127 or ch in {"\u0085", "\u2028", "\u2029"} for ch in path_str
    ):
        raise ValueError("invalid manifest path")
    try:
        raw_path = Path(manifest_path)
    except TypeError as exc:
        raise ValueError("invalid manifest path") from exc

    try:
        resolved = Path(os.path.realpath(raw_path))
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise ValueError("invalid manifest path") from exc

    suffixes = _ALLOWED_MANIFEST_SUFFIXES if allowed_suffixes is None else allowed_suffixes
    if resolved.suffix.lower() not in suffixes:
        raise ValueError("unsupported manifest suffix")

    workspace = workspace_root()
    if workspace is not None:
        try:
            resolved.relative_to(workspace)
        except ValueError as exc:
            raise ValueError("path outside workspace root") from exc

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


def read_safe_manifest_text(
    manifest_path: str | Path,
    *,
    allowed_suffixes: Collection[str] | None = None,
) -> tuple[Path, str]:
    """Read a confined file through a descriptor under the MCP byte limit."""
    path = resolve_safe_manifest_path(manifest_path, allowed_suffixes=allowed_suffixes)
    text = read_text_limited(
        path,
        max_bytes=manifest_max_bytes(),
        label="manifest",
        limit_name=_MAX_MANIFEST_BYTES_ENV,
    )
    return path, text
