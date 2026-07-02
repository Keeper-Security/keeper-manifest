"""Shared manifest path guards for MCP tools."""

from __future__ import annotations

import os
from pathlib import Path

from keeper_manifest.core.resource_limits import positive_int_env

_WORKSPACE_ROOT_ENV = "KEEPER_MANIFEST_WORKSPACE_ROOT"
_MAX_MANIFEST_BYTES_ENV = "KEEPER_MANIFEST_MCP_MAX_MANIFEST_BYTES"
_DEFAULT_MAX_MANIFEST_BYTES = 1_048_576
_ALLOWED_MANIFEST_SUFFIXES = {".yaml", ".yml", ".json"}


def manifest_max_bytes() -> int:
    """Return configured manifest byte cap for MCP file reads."""
    return positive_int_env(_MAX_MANIFEST_BYTES_ENV, _DEFAULT_MAX_MANIFEST_BYTES)


def resolve_safe_manifest_path(manifest_path: str | Path) -> Path:
    """Resolve a manifest path under suffix, size, and optional workspace fences."""
    try:
        raw_path = Path(manifest_path)
    except TypeError as exc:
        raise ValueError("invalid manifest path") from exc

    try:
        resolved = Path(os.path.realpath(raw_path))
    except (OSError, RuntimeError, TypeError) as exc:
        raise ValueError("invalid manifest path") from exc

    if resolved.suffix.lower() not in _ALLOWED_MANIFEST_SUFFIXES:
        raise ValueError("unsupported manifest suffix")

    workspace_root = os.environ.get(_WORKSPACE_ROOT_ENV)
    if workspace_root:
        try:
            workspace = Path(os.path.realpath(workspace_root))
        except (OSError, RuntimeError, TypeError) as exc:
            raise ValueError("invalid workspace root") from exc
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
